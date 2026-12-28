"""Reference comparison cases for RD-11..RD-25 (role/assessment reads).

The old Click CLI exposes the role workflows under the ``instructor`` and
``student`` groups; the planned ``lh`` CLI uses the D-04 shared or role-explicit
spellings.  Each invocation maps the reference argv to the planned native
argv explicitly.  Assertions check projections, request routes, pagination,
error payloads, usage contracts and secret absence on both targets without
skipping the native side.
"""
from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from .support import (
    ORIGIN,
    WHOAMI_PATH,
    Reply,
    TargetCase,
    assert_error_line,
    assert_failure_payload,
    assert_no_secrets_in_result,
    assert_requests,
    canonical_message,
    case_registry,
    expect_exit,
    expect_no_stderr,
    expect_stdout_empty,
    install_routes,
    json_reply,
    parse_failure,
    parse_json_document,
    parse_usage_failure,
    run_raw,
    seed_cookies,
    stderr_error_line,
    text_reply,
)

CASES, case = case_registry()

API_LE_PATH = "/d2l/api/le/1.93"
API_LP_PATH = "/d2l/api/lp/1.47"

RAW_SECRET_FIELDS = {
    "Password": "RAW_PASSWORD_SENTINEL",  # pragma: allowlist secret
    "Secret": "RAW_SECRET_SENTINEL",  # pragma: allowlist secret
    "Token": "RAW_TOKEN_SENTINEL",
    "Email": "RAW_EMAIL_SENTINEL",
    "Login": "RAW_LOGIN_SENTINEL",
    "UserName": "RAW_USERNAME_SENTINEL",
    "OrgUnitName": "RAW_ORG_SENTINEL",
    "SectionCode": "RAW_SECTION_SENTINEL",
    "GroupCode": "RAW_GROUP_SENTINEL",
    "UnknownField": "RAW_UNKNOWN_SENTINEL",
}
RAW_SECRET_TOKENS = tuple(RAW_SECRET_FIELDS.values())
OVERLONG_TEXT = "x" * 65537
WHOAMI_ID = 900001


def _with_secrets(payload: dict[str, Any]) -> dict[str, Any]:
    return {**payload, **RAW_SECRET_FIELDS}


def _le_path(course_id: int | str, suffix: str) -> str:
    return f"{API_LE_PATH}/{course_id}/{suffix.lstrip('/')}"


def _lp_path(course_id: int | str, suffix: str) -> str:
    return f"{API_LP_PATH}/{course_id}/{suffix.lstrip('/')}"


def _next_url(path: str, query: str = "page=2", *, absolute: bool = True) -> str:
    return f"{ORIGIN}{path}?{query}" if absolute else f"?{query}"


def _paged(first: Any, second: Any, *, page_query: str = "page=2"):
    first_reply = first if isinstance(first, Reply) else json_reply(first)
    second_reply = second if isinstance(second, Reply) else json_reply(second)

    def handler(request: Any) -> Any:
        if request.query == "":
            return first_reply
        if request.query == page_query:
            return second_reply
        return text_reply(f"unexpected query: {request.query}", status=500)

    return handler


def _whoami_route() -> dict[tuple[str, str], Any]:
    return {("GET", WHOAMI_PATH): json_reply({"Identifier": WHOAMI_ID})}


def _opts(json_output: bool) -> list[str]:
    return ["--json"] if json_output else []


def _run_role(
    tc: TargetCase,
    role: str,
    ref_leaf: list[str],
    native_leaf: list[str],
    ids: tuple[Any, ...] = (),
    *,
    json_output: bool = False,
    **kwargs: Any,
):
    text_ids = [str(item) for item in ids]
    ref = [role, *ref_leaf, *text_ids, *_opts(json_output)]
    nat = [*native_leaf, *text_ids, *_opts(json_output)]
    return run_raw(tc, ref, nat, **kwargs)


def _role_canonical(message: str) -> str:
    """Apply approved D-04 renames plus the planned grade-list recovery name."""
    text = canonical_message(message)
    return text.replace("lh grades ", "lh grade list ")


def _absent(result: Any, tokens: list[str] | tuple[str, ...], label: str) -> None:
    for token in tokens:
        if token and (token in result.stdout or token in result.stderr):
            raise AssertionError(f"{label}: leaked forbidden token {token!r}")


def _check_common(
    result: Any,
    *,
    label: str,
    cookies: dict[str, str] | None,
    secrets: dict[str, str] | None,
    requests: list[tuple[str, str]] | None,
    forbidden: list[str] | tuple[str, ...] | None,
) -> None:
    if requests is not None:
        assert_requests(result, requests, label, cookies=cookies)
    if secrets is not None:
        assert_no_secrets_in_result(result, secrets, label)
    if forbidden:
        _absent(result, forbidden, label)


def _assert_success_json(
    tc: TargetCase,
    result: Any,
    expected: Any,
    *,
    label: str,
    cookies: dict[str, str],
    secrets: dict[str, str],
    requests: list[tuple[str, str]] | None = None,
    forbidden: list[str] | tuple[str, ...] | None = None,
) -> Any:
    expect_exit(result, 0, label)
    expect_no_stderr(result, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if not isinstance(doc, dict) or set(doc) != {"ok", "data"} or doc.get("ok") is not True:
            raise AssertionError(f"{label}: native success lacks the D-06 ok=true envelope")
        doc = doc["data"]
    if doc != expected:
        raise AssertionError(f"{label}: JSON document mismatch: {doc!r} != {expected!r}")
    _check_common(
        result, label=label, cookies=cookies, secrets=secrets, requests=requests, forbidden=forbidden
    )
    return doc


def _assert_human_json(
    tc: TargetCase,
    result: Any,
    expected: Any,
    *,
    label: str,
    cookies: dict[str, str],
    secrets: dict[str, str],
    requests: list[tuple[str, str]] | None = None,
    forbidden: list[str] | tuple[str, ...] | None = None,
) -> Any:
    expect_exit(result, 0, label)
    expect_no_stderr(result, label)
    doc = parse_json_document(result.stdout)
    if doc != expected:
        raise AssertionError(f"{label}: human JSON document mismatch: {doc!r} != {expected!r}")
    wanted = json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if result.stdout != wanted:
        raise AssertionError(f"{label}: human output is not pretty-printed JSON with 2-space indent")
    _check_common(
        result, label=label, cookies=cookies, secrets=secrets, requests=requests, forbidden=forbidden
    )
    return doc


def _assert_role_failure(
    tc: TargetCase,
    result: Any,
    expected_fields: dict[str, Any],
    expected_message: str,
    *,
    label: str,
    cookies: dict[str, str],
    secrets: dict[str, str] | None = None,
    requests: list[tuple[str, str]] | None = None,
    forbidden: list[str] | tuple[str, ...] | None = None,
    human: bool = False,
) -> None:
    if human:
        expect_exit(result, 1, label)
        expect_stdout_empty(result, label)
    else:
        raw_doc, message = parse_failure(tc, result, label)
        if _role_canonical(message) != _role_canonical(expected_message):
            raise AssertionError(
                f"{label}: failure message mismatch: {message!r} != {expected_message!r}"
            )
        assert_failure_payload(tc, raw_doc, expected_fields, label)
    actual_line = _role_canonical(stderr_error_line(result))
    wanted_line = _role_canonical(expected_message)
    if actual_line != wanted_line:
        raise AssertionError(
            f"{label}: stderr error line mismatch: {actual_line!r} != {wanted_line!r}"
        )
    _check_common(
        result, label=label, cookies=cookies, secrets=secrets, requests=requests, forbidden=forbidden
    )


def _assert_http_failure(
    tc: TargetCase,
    run_fn: Any,
    path: str,
    *,
    status: int,
    message: str,
    expected_fields: dict[str, Any],
    label: str,
    cookies: dict[str, str],
    secrets: dict[str, str],
    whoami: bool = False,
    body_secret: str = "RESPONSE_BODY_SENTINEL",
    human: bool = False,
    forbidden: list[str] | tuple[str, ...] | None = None,
) -> None:
    routes: dict[tuple[str, str], Any] = {
        ("GET", path): text_reply(
            f"password={body_secret} https://lighthouse.manipal.edu/private", status=status
        )
    }
    if whoami:
        routes.update(_whoami_route())
    install_routes(tc, routes)
    result = run_fn()
    expected_requests = [("GET", path)]
    if whoami:
        expected_requests.append(("GET", WHOAMI_PATH))
    tokens = list(forbidden or []) + [
        body_secret,
        "https://lighthouse.manipal.edu/private",
    ]
    _assert_role_failure(
        tc,
        result,
        expected_fields,
        message,
        label=label,
        cookies=cookies,
        secrets=secrets,
        requests=expected_requests,
        forbidden=tokens,
        human=human,
    )


def _assert_usage_json(
    tc: TargetCase,
    result: Any,
    *,
    label: str,
    forbidden: list[str] | tuple[str, ...] = (),
    secrets: dict[str, str] | None = None,
) -> None:
    parse_usage_failure(tc, result, label)
    assert_error_line(result, "Error: Invalid command arguments. See --help.", label)
    _absent(result, forbidden, label)
    if secrets is not None:
        assert_no_secrets_in_result(result, secrets, label)
    assert_requests(result, [], label)


def _assert_usage_human(
    tc: TargetCase,
    result: Any,
    *,
    label: str,
    forbidden: list[str] | tuple[str, ...] = (),
) -> None:
    expect_exit(result, 2, label)
    expect_stdout_empty(result, label)
    assert_error_line(result, "Error: Invalid command arguments. See --help.", label)
    _absent(result, forbidden, label)
    assert_requests(result, [], label)


# ---------------------------------------------------------------------------
# RD-11 — role quiz detail
# ---------------------------------------------------------------------------

@case("RD-11", "role quiz detail projection, human/JSON, 403, usage and limits", "RD-11")
def rd_11_role_quiz_detail(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course, quiz = 3101, 55
    path = _le_path(course, f"quizzes/{quiz}")
    raw_quiz = _with_secrets(
        {
            "QuizId": quiz,
            "Name": "  Midterm   Quiz  ",
            "Description": {
                "Text": "  Read   carefully  ",
                "Password": "NESTED_PASSWORD_SENTINEL",  # pragma: allowlist secret
                "Unknown": "NESTED_UNKNOWN_SENTINEL",
            },
            "Instructions": {"Content": "password=NESTED_CONTENT_SENTINEL", "Type": "Text"},
            "AttemptsAllowed": {
                "IsUnlimited": False,
                "NumberOfAttemptsAllowed": 2,
                "Secret": "NESTED_SECRET_SENTINEL",  # pragma: allowlist secret
            },
            "SubmissionTimeLimit": {
                "IsEnforced": True,
                "TimeLimitValue": 30,
                "CookieValue": "NESTED_COOKIE_SENTINEL",
            },
            "Score": 10**30,
            "Bonus": 0.001,
            "Points": 100,
            "IsActive": True,
            "PagingTypeId": 1,
            "PreventMovingBackwards": False,
        }
    )
    expected = {
        "course_id": course,
        "data": {
            "QuizId": quiz,
            "Name": "Midterm Quiz",
            "Description": {"Text": "Read carefully"},
            "Instructions": {"Content": "", "Type": "Text"},
            "AttemptsAllowed": {"IsUnlimited": False, "NumberOfAttemptsAllowed": 2},
            "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 30},
            "Score": None,
            "Bonus": 0.001,
            "Points": 100,
            "IsActive": True,
            "PagingTypeId": 1,
            "PreventMovingBackwards": False,
        },
    }
    forbidden = list(RAW_SECRET_TOKENS) + [
        "NESTED_PASSWORD_SENTINEL",
        "NESTED_UNKNOWN_SENTINEL",
        "NESTED_CONTENT_SENTINEL",
        "NESTED_SECRET_SENTINEL",
        "NESTED_COOKIE_SENTINEL",
    ]
    for role in ("instructor", "student"):
        install_routes(tc, {("GET", path): json_reply(raw_quiz)})
        result = _run_role(tc, role, ["quiz"], ["assessment", "quiz", "show"], (course, quiz), json_output=True)
        _assert_success_json(
            tc,
            result,
            expected,
            label=f"RD-11 {role} json",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", path)],
            forbidden=forbidden,
        )
        install_routes(tc, {("GET", path): json_reply(raw_quiz)})
        human = _run_role(tc, role, ["quiz"], ["assessment", "quiz", "show"], (course, quiz))
        _assert_human_json(
            tc,
            human,
            expected,
            label=f"RD-11 {role} human",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", path)],
            forbidden=forbidden,
        )

    empty_fields = {"course_id": course, "data": None}
    # Empty detail object stays an empty projected object.
    install_routes(tc, {("GET", path): json_reply({})})
    empty_json = _run_role(tc, "instructor", ["quiz"], ["assessment", "quiz", "show"], (course, quiz), json_output=True)
    _assert_success_json(
        tc,
        empty_json,
        {"course_id": course, "data": {}},
        label="RD-11 empty json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
    )

    # Permission failure probes whoami once; body and identifiers stay hidden.
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "instructor", ["quiz"], ["assessment", "quiz", "show"], (course, quiz), json_output=True),
        path,
        status=403,
        message="Permission denied (HTTP 403).",
        expected_fields=empty_fields,
        label="RD-11 instructor 403 json",
        cookies=cookies,
        secrets=secrets,
        whoami=True,
        body_secret="QUIZ_403_SECRET",  # pragma: allowlist secret gitleaks:allow
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "student", ["quiz"], ["assessment", "quiz", "show"], (course, quiz)),
        path,
        status=403,
        message="Permission denied (HTTP 403).",
        expected_fields=empty_fields,
        label="RD-11 student 403 human",
        cookies=cookies,
        secrets=secrets,
        whoami=True,
        body_secret="QUIZ_403_HUMAN_SECRET",  # pragma: allowlist secret
        human=True,
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "instructor", ["quiz"], ["assessment", "quiz", "show"], (course, quiz), json_output=True),
        path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=empty_fields,
        label="RD-11 404 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="QUIZ_404_SECRET",  # pragma: allowlist secret gitleaks:allow
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "student", ["quiz"], ["assessment", "quiz", "show"], (course, quiz), json_output=True),
        path,
        status=500,
        message="Remote server error (HTTP 500).",
        expected_fields=empty_fields,
        label="RD-11 500 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="QUIZ_500_SECRET",  # pragma: allowlist secret gitleaks:allow
    )

    # Projection depth limit (>16) maps to the fixed command failure.
    deep: Any = "leaf"
    for _ in range(17):
        deep = [deep]
    install_routes(tc, {("GET", path): json_reply(_with_secrets({"Name": deep}))})
    limited = _run_role(tc, "instructor", ["quiz"], ["assessment", "quiz", "show"], (course, quiz), json_output=True)
    _assert_role_failure(
        tc,
        limited,
        empty_fields,
        "Command failed.",
        label="RD-11 depth limit json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
        forbidden=["RAW_SECRET_SENTINEL"],
    )

    # Non-positive / non-integer IDs fail before any request and never echo input.
    bad_id = "bad-QUIZ_ID_SENTINEL"
    for role in ("instructor", "student"):
        for argv_ids, token in (((0, quiz), "0"), ((course, 0), "0"), ((course, bad_id), bad_id)):
            install_routes(tc, {("GET", path): json_reply(raw_quiz)})
            usage = _run_role(tc, role, ["quiz"], ["assessment", "quiz", "show"], argv_ids, json_output=True)
            _assert_usage_json(
                tc,
                usage,
                label=f"RD-11 {role} usage {argv_ids}",
                forbidden=[bad_id, "QUIZ_ID_SENTINEL"],
                secrets=secrets,
            )
    install_routes(tc, {("GET", path): json_reply(raw_quiz)})
    usage_human = _run_role(tc, "instructor", ["quiz"], ["assessment", "quiz", "show"], (course, bad_id))
    _assert_usage_human(
        tc, usage_human, label="RD-11 usage human", forbidden=[bad_id, "QUIZ_ID_SENTINEL"]
    )
    return {"scenarios": 15}


# ---------------------------------------------------------------------------
# RD-12 — role quiz list
# ---------------------------------------------------------------------------

@case("RD-12", "role quiz list projection, pagination, human/JSON and failures", "RD-12")
def rd_12_role_quiz_list(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 3102
    path = _le_path(course, "quizzes/")
    q1 = _with_secrets(
        {"QuizId": 1, "Name": "  Quiz   One  ", "IsActive": True, "Score": 10**30}
    )
    q2 = _with_secrets(
        {
            "QuizId": 2,
            "Name": "password=ITEM_NAME_SENTINEL",
            "Description": "\x1b[31mred",
            "IsActive": False,
        }
    )
    q3 = _with_secrets({"QuizId": 3, "Name": "Café – Third", "IsActive": True})
    item1 = {"QuizId": 1, "Name": "Quiz One", "IsActive": True, "Score": None}
    item2 = {"QuizId": 2, "Name": "", "Description": "", "IsActive": False}
    item3 = {"QuizId": 3, "Name": "Café – Third", "IsActive": True}
    expected = {"course_id": course, "data": [item1, item2, item3]}
    forbidden = list(RAW_SECRET_TOKENS) + ["ITEM_NAME_SENTINEL"]
    routes = {
        ("GET", path): _paged(
            {"Objects": [q1, q2], "Next": _next_url(path)},
            {"Objects": [q3]},
        )
    }
    for role in ("instructor", "student"):
        install_routes(tc, routes)
        result = _run_role(tc, role, ["quizzes"], ["assessment", "quiz", "list"], (course,), json_output=True)
        _assert_success_json(
            tc,
            result,
            expected,
            label=f"RD-12 {role} json",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", path), ("GET", path + "?page=2")],
            forbidden=forbidden,
        )
    install_routes(tc, routes)
    human = _run_role(tc, "instructor", ["quizzes"], ["assessment", "quiz", "list"], (course,))
    _assert_human_json(
        tc,
        human,
        expected,
        label="RD-12 instructor human",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path), ("GET", path + "?page=2")],
        forbidden=forbidden,
    )

    # Plain array response returns directly without a Next link.
    install_routes(tc, {("GET", path): json_reply([q3])})
    plain = _run_role(tc, "student", ["quizzes"], ["assessment", "quiz", "list"], (course,), json_output=True)
    _assert_success_json(
        tc,
        plain,
        {"course_id": course, "data": [item3]},
        label="RD-12 plain list json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
        forbidden=forbidden,
    )

    # Empty paginated slice.
    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    empty = _run_role(tc, "instructor", ["quizzes"], ["assessment", "quiz", "list"], (course,), json_output=True)
    _assert_success_json(
        tc,
        empty,
        {"course_id": course, "data": []},
        label="RD-12 empty json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
    )

    failure_fields = {"course_id": course, "data": None}
    # Scalar and malformed items shapes map to the fixed network message.
    for payload, label in (
        ("not-an-object", "RD-12 scalar shape json"),
        ({"Objects": "not-a-list"}, "RD-12 bad items json"),
    ):
        install_routes(tc, {("GET", path): json_reply(payload)})
        malformed = _run_role(tc, "instructor", ["quizzes"], ["assessment", "quiz", "list"], (course,), json_output=True)
        _assert_role_failure(
            tc,
            malformed,
            failure_fields,
            "Network error. Check your connection and try again.",
            label=label,
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", path)],
        )

    # Untrusted pagination origin is rejected before a second request.
    install_routes(
        tc,
        {
            ("GET", path): json_reply(
                {"Objects": [q1], "Next": "https://evil.invalid/d2l/api/le/1.93/3102/quizzes/?page=2"}
            )
        },
    )
    hostile = _run_role(tc, "instructor", ["quizzes"], ["assessment", "quiz", "list"], (course,), json_output=True)
    _assert_role_failure(
        tc,
        hostile,
        failure_fields,
        "Network error. Check your connection and try again.",
        label="RD-12 hostile Next json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
    )

    # A link that climbs out of its path or uses a backslash is never followed.
    for unsafe_next in (
        f"{path}../../../../lp/1.0/users/whoami",
        f"{ORIGIN}{path}%2E%2e/20",
        f"{path}..%2f20",
        f"{path}%5C20",
    ):
        install_routes(tc, {("GET", path): json_reply({"Objects": [q1], "Next": unsafe_next})})
        unsafe = _run_role(
            tc, "instructor", ["quizzes"], ["assessment", "quiz", "list"], (course,), json_output=True
        )
        _assert_role_failure(
            tc,
            unsafe,
            failure_fields,
            "Network error. Check your connection and try again.",
            label=f"RD-12 unsafe Next {unsafe_next}",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", path)],
        )

    # Pagination cycle is bounded before issuing the repeated request.
    install_routes(
        tc,
        {
            ("GET", path): _paged(
                {"Objects": [q1], "Next": _next_url(path)},
                {"Objects": [q3], "Next": f"{ORIGIN}{path}"},
            )
        },
    )
    cycle = _run_role(tc, "student", ["quizzes"], ["assessment", "quiz", "list"], (course,), json_output=True)
    _assert_role_failure(
        tc,
        cycle,
        failure_fields,
        "Network error. Check your connection and try again.",
        label="RD-12 cycle json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path), ("GET", path + "?page=2")],
    )

    # Forbidden second page keeps status without echoing the body.
    install_routes(
        tc,
        {
            ("GET", path): _paged(
                {"Objects": [q1], "Next": _next_url(path)},
                text_reply("password=QUIZ_LIST_PAGE2_SECRET", status=403),
            ),
            **_whoami_route(),
        },
    )
    forbidden_page = _run_role(
        tc, "instructor", ["quizzes"], ["assessment", "quiz", "list"], (course,), json_output=True
    )
    _assert_role_failure(
        tc,
        forbidden_page,
        failure_fields,
        "Permission denied (HTTP 403).",
        label="RD-12 page2 403 json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path), ("GET", path + "?page=2"), ("GET", WHOAMI_PATH)],
        forbidden=["QUIZ_LIST_PAGE2_SECRET"],
    )

    # Node budget (>20000) maps to the fixed command failure.
    install_routes(
        tc,
        {("GET", path): json_reply({"Objects": [{"QuizId": 4, "Name": [None] * 20001}]})},
    )
    budget = _run_role(tc, "instructor", ["quizzes"], ["assessment", "quiz", "list"], (course,), json_output=True)
    _assert_role_failure(
        tc,
        budget,
        failure_fields,
        "Command failed.",
        label="RD-12 node budget json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
    )

    bad_course = "bad-COURSE_ID_SENTINEL"
    for role in ("instructor", "student"):
        for course_arg, token in ((0, "0"), (bad_course, bad_course)):
            install_routes(tc, {("GET", path): json_reply({"Objects": []})})
            usage = _run_role(tc, role, ["quizzes"], ["assessment", "quiz", "list"], (course_arg,), json_output=True)
            _assert_usage_json(
                tc,
                usage,
                label=f"RD-12 {role} usage {course_arg}",
                forbidden=[bad_course, "COURSE_ID_SENTINEL"],
                secrets=secrets,
            )
    return {"scenarios": 14}


# ---------------------------------------------------------------------------
# RD-13 — role assignment detail
# ---------------------------------------------------------------------------

@case("RD-13", "role assignment detail projection, human/JSON, 403 and usage", "RD-13")
def rd_13_role_assignment_detail(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course, folder = 3103, 44
    path = _le_path(course, f"dropbox/folders/{folder}")
    raw_assignment = _with_secrets(
        {
            "Id": folder,
            "Name": "password=FOLDER_NAME_SENTINEL",
            "Description": "\x1b[0mFolder   desc\x1b",
            "Subject": "  Multi   spaced  ",
            "Instructions": OVERLONG_TEXT,
            "CustomInstructions": {
                "Text": "  Submit   PDF  ",
                "Html": "<p>Do it</p>",
                "Password": "NESTED_INSTR_PASSWORD",  # pragma: allowlist secret
                "Unknown": "NESTED_INSTR_UNKNOWN",
            },
            "Availability": {
                "StartDate": "2026-01-01T00:00:00Z",
                "EndDate": "2026-03-05T18:29:00Z",
                "DueDate": "2026-03-01T00:00:00Z",
                "EndDateAvailabilityType": 0,
                "IsHidden": False,
                "Token": "NESTED_AVAIL_TOKEN",
            },
            "SubmissionType": 1,
            "CompletionType": 0,
            "DropboxType": 2,
            "GradeItemId": None,
            "IsHidden": False,
            "IsAnonymous": True,
            "ScoreDenominator": 10**30,
            "DueDate": "2026-03-01T00:00:00Z",
            "AttachmentCount": 2,
            "TotalFiles": 2,
        }
    )
    expected = {
        "course_id": course,
        "data": {
            "Id": folder,
            "Name": "",
            "Description": "",
            "Subject": "Multi spaced",
            "Instructions": "",
            "CustomInstructions": {"Text": "Submit PDF", "Html": "<p>Do it</p>"},
            "Availability": {
                "StartDate": "2026-01-01T00:00:00Z",
                "EndDate": "2026-03-05T18:29:00Z",
                "DueDate": "2026-03-01T00:00:00Z",
                "EndDateAvailabilityType": 0,
                "IsHidden": False,
            },
            "SubmissionType": 1,
            "CompletionType": 0,
            "DropboxType": 2,
            "GradeItemId": None,
            "IsHidden": False,
            "IsAnonymous": True,
            "ScoreDenominator": None,
            "DueDate": "2026-03-01T00:00:00Z",
            "AttachmentCount": 2,
            "TotalFiles": 2,
        },
    }
    forbidden = list(RAW_SECRET_TOKENS) + [
        "FOLDER_NAME_SENTINEL",
        "NESTED_INSTR_PASSWORD",
        "NESTED_INSTR_UNKNOWN",
        "NESTED_AVAIL_TOKEN",
        OVERLONG_TEXT,
    ]
    for role in ("instructor", "student"):
        install_routes(tc, {("GET", path): json_reply(raw_assignment)})
        result = _run_role(
            tc, role, ["assignment"], ["assessment", "assignment", "show"], (course, folder), json_output=True
        )
        _assert_success_json(
            tc,
            result,
            expected,
            label=f"RD-13 {role} json",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", path)],
            forbidden=forbidden,
        )
    install_routes(tc, {("GET", path): json_reply(raw_assignment)})
    human = _run_role(tc, "instructor", ["assignment"], ["assessment", "assignment", "show"], (course, folder))
    _assert_human_json(
        tc,
        human,
        expected,
        label="RD-13 instructor human",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
        forbidden=forbidden,
    )

    failure_fields = {"course_id": course, "data": None}
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc, "instructor", ["assignment"], ["assessment", "assignment", "show"], (course, folder), json_output=True
        ),
        path,
        status=403,
        message="Permission denied (HTTP 403).",
        expected_fields=failure_fields,
        label="RD-13 403 json",
        cookies=cookies,
        secrets=secrets,
        whoami=True,
        body_secret="ASSIGN_403_SECRET",  # pragma: allowlist secret gitleaks:allow
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc, "student", ["assignment"], ["assessment", "assignment", "show"], (course, folder)
        ),
        path,
        status=403,
        message="Permission denied (HTTP 403).",
        expected_fields=failure_fields,
        label="RD-13 student 403 human",
        cookies=cookies,
        secrets=secrets,
        whoami=True,
        body_secret="ASSIGN_403_HUMAN_SECRET",  # pragma: allowlist secret
        human=True,
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc, "student", ["assignment"], ["assessment", "assignment", "show"], (course, folder), json_output=True
        ),
        path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=failure_fields,
        label="RD-13 404 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="ASSIGN_404_SECRET",  # pragma: allowlist secret
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc, "instructor", ["assignment"], ["assessment", "assignment", "show"], (course, folder), json_output=True
        ),
        path,
        status=500,
        message="Remote server error (HTTP 500).",
        expected_fields=failure_fields,
        label="RD-13 500 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="ASSIGN_500_SECRET",  # pragma: allowlist secret
    )

    bad_id = "bad-FOLDER_ID_SENTINEL"
    for role in ("instructor", "student"):
        for argv_ids in ((0, folder), (course, 0), (course, bad_id)):
            install_routes(tc, {("GET", path): json_reply(raw_assignment)})
            usage = _run_role(
                tc, role, ["assignment"], ["assessment", "assignment", "show"], argv_ids, json_output=True
            )
            _assert_usage_json(
                tc,
                usage,
                label=f"RD-13 {role} usage {argv_ids}",
                forbidden=[bad_id, "FOLDER_ID_SENTINEL"],
                secrets=secrets,
            )
    install_routes(tc, {("GET", path): json_reply(raw_assignment)})
    usage_human = _run_role(
        tc, "student", ["assignment"], ["assessment", "assignment", "show"], (course, bad_id)
    )
    _assert_usage_human(
        tc, usage_human, label="RD-13 usage human", forbidden=[bad_id, "FOLDER_ID_SENTINEL"]
    )
    return {"scenarios": 14}


# ---------------------------------------------------------------------------
# RD-14 — role assignment list
# ---------------------------------------------------------------------------

@case("RD-14", "role assignment list projection, pagination, 403 and human/JSON", "RD-14")
def rd_14_role_assignment_list(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 3104
    path = _le_path(course, "dropbox/folders/")
    f1 = _with_secrets(
        {
            "Id": 1,
            "Name": "  Assignment   One  ",
            "Description": "Simple   text",
            "IsHidden": False,
            "SubmissionType": 0,
            "DueDate": "2026-04-01T00:00:00Z",
            "AttachmentCount": 1,
            "TotalFiles": 1,
            "ScoreDenominator": 10**30,
            "Availability": {
                "EndDate": None,
                "EndDateAvailabilityType": 0,
                "Password": "NESTED_AVAIL_SECRET",  # pragma: allowlist secret
            },
        }
    )
    f2 = _with_secrets(
        {
            "Id": 2,
            "Name": "password=FOLDER_ITEM_SENTINEL",
            "Description": "\x1b[31mcontrol",
            "IsHidden": True,
        }
    )
    f3 = _with_secrets({"Id": 3, "Name": "Third   Folder", "IsHidden": False, "AttachmentCount": 0})
    item1 = {
        "Id": 1,
        "Name": "Assignment One",
        "Description": "Simple text",
        "IsHidden": False,
        "SubmissionType": 0,
        "DueDate": "2026-04-01T00:00:00Z",
        "AttachmentCount": 1,
        "TotalFiles": 1,
        "ScoreDenominator": None,
        "Availability": {"EndDate": None, "EndDateAvailabilityType": 0},
    }
    item2 = {"Id": 2, "Name": "", "Description": "", "IsHidden": True}
    item3 = {"Id": 3, "Name": "Third Folder", "IsHidden": False, "AttachmentCount": 0}
    expected = {"course_id": course, "data": [item1, item2, item3]}
    forbidden = list(RAW_SECRET_TOKENS) + ["FOLDER_ITEM_SENTINEL", "NESTED_AVAIL_SECRET"]
    routes = {
        ("GET", path): _paged(
            {"Objects": [f1, f2], "Next": _next_url(path, absolute=False)},
            {"Objects": [f3]},
        )
    }
    for role in ("instructor", "student"):
        install_routes(tc, routes)
        result = _run_role(tc, role, ["assignments"], ["assessment", "assignment", "list"], (course,), json_output=True)
        _assert_success_json(
            tc,
            result,
            expected,
            label=f"RD-14 {role} json",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", path), ("GET", path + "?page=2")],
            forbidden=forbidden,
        )
    install_routes(tc, routes)
    human = _run_role(tc, "instructor", ["assignments"], ["assessment", "assignment", "list"], (course,))
    _assert_human_json(
        tc,
        human,
        expected,
        label="RD-14 instructor human",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path), ("GET", path + "?page=2")],
        forbidden=forbidden,
    )

    # Plain array response returns directly.
    install_routes(tc, {("GET", path): json_reply([f3])})
    plain = _run_role(tc, "student", ["assignments"], ["assessment", "assignment", "list"], (course,), json_output=True)
    _assert_success_json(
        tc,
        plain,
        {"course_id": course, "data": [item3]},
        label="RD-14 plain list json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
        forbidden=forbidden,
    )

    # Empty paginated list.
    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    empty = _run_role(tc, "instructor", ["assignments"], ["assessment", "assignment", "list"], (course,), json_output=True)
    _assert_success_json(
        tc,
        empty,
        {"course_id": course, "data": []},
        label="RD-14 empty json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
    )

    failure_fields = {"course_id": course, "data": None}
    # Forbidden second page preserves permission status and hides the body.
    install_routes(
        tc,
        {
            ("GET", path): _paged(
                {"Objects": [f1], "Next": _next_url(path)},
                text_reply("password=ASSIGN_LIST_PAGE2_SECRET", status=403),
            ),
            **_whoami_route(),
        },
    )
    forbidden_page = _run_role(
        tc, "instructor", ["assignments"], ["assessment", "assignment", "list"], (course,), json_output=True
    )
    _assert_role_failure(
        tc,
        forbidden_page,
        failure_fields,
        "Permission denied (HTTP 403).",
        label="RD-14 page2 403 json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path), ("GET", path + "?page=2"), ("GET", WHOAMI_PATH)],
        forbidden=["ASSIGN_LIST_PAGE2_SECRET"],
    )

    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc, "student", ["assignments"], ["assessment", "assignment", "list"], (course,), json_output=True
        ),
        path,
        status=500,
        message="Remote server error (HTTP 500).",
        expected_fields=failure_fields,
        label="RD-14 500 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="ASSIGN_LIST_500_SECRET",  # pragma: allowlist secret
    )

    bad_course = "bad-ASSIGN_COURSE_SENTINEL"
    for role in ("instructor", "student"):
        for course_arg in (0, bad_course):
            install_routes(tc, {("GET", path): json_reply({"Objects": []})})
            usage = _run_role(
                tc, role, ["assignments"], ["assessment", "assignment", "list"], (course_arg,), json_output=True
            )
            _assert_usage_json(
                tc,
                usage,
                label=f"RD-14 {role} usage {course_arg}",
                forbidden=[bad_course, "ASSIGN_COURSE_SENTINEL"],
                secrets=secrets,
            )
    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    usage_human = _run_role(tc, "instructor", ["assignments"], ["assessment", "assignment", "list"], (bad_course,))
    _assert_usage_human(
        tc, usage_human, label="RD-14 usage human", forbidden=[bad_course, "ASSIGN_COURSE_SENTINEL"]
    )
    return {"scenarios": 13}


# ---------------------------------------------------------------------------
# RD-15 — role my-sections (LP route)
# ---------------------------------------------------------------------------

@case("RD-15", "my-sections LP route, pagination, projection and errors", "RD-15")
def rd_15_my_sections(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 3201
    path = _lp_path(course, "sections/mysections/")
    s1 = _with_secrets(
        {
            "SectionId": 11,
            "Name": "  Section   A ",
            "Code": "SECA",
            "Description": "  Intro   section ",
            "EnrollmentStyle": 2,
            "EnrollmentQuantity": 30,
            "MaxUsersPerGroup": 5,
            "AutoEnroll": True,
            "GroupCategoryId": 7,
        }
    )
    s2 = _with_secrets(
        {
            "SectionId": 12,
            "Name": "password=SECTION_NAME_SENTINEL",
            "Code": "  ",
            "Description": "\x1b[32m",
            "EnrollmentStyle": "bad",
            "EnrollmentQuantity": 10**30,
        }
    )
    expected = {
        "course_id": course,
        "data": [
            {
                "SectionId": 11,
                "Name": "Section A",
                "Code": "SECA",
                "Description": "Intro section",
                "EnrollmentStyle": 2,
                "EnrollmentQuantity": 30,
                "MaxUsersPerGroup": 5,
                "AutoEnroll": True,
                "GroupCategoryId": 7,
            },
            {
                "SectionId": 12,
                "Name": "",
                "Code": "",
                "Description": "",
                "EnrollmentStyle": "bad",
                "EnrollmentQuantity": None,
            },
        ],
    }
    forbidden = list(RAW_SECRET_TOKENS) + ["SECTION_NAME_SENTINEL"]
    routes = {
        ("GET", path): _paged(
            {"Objects": [s1], "Next": _next_url(path, absolute=False)},
            {"Objects": [s2]},
        )
    }
    expected_requests = [("GET", path), ("GET", path + "?page=2")]
    for role in ("instructor", "student"):
        install_routes(tc, routes)
        result = _run_role(tc, role, ["my-sections"], ["course", "sections"], (course,), json_output=True)
        _assert_success_json(
            tc,
            result,
            expected,
            label=f"RD-15 {role} json",
            cookies=cookies,
            secrets=secrets,
            requests=expected_requests,
            forbidden=forbidden,
        )
    install_routes(tc, routes)
    human = _run_role(tc, "instructor", ["my-sections"], ["course", "sections"], (course,))
    _assert_human_json(
        tc,
        human,
        expected,
        label="RD-15 instructor human",
        cookies=cookies,
        secrets=secrets,
        requests=expected_requests,
        forbidden=forbidden,
    )

    failure_fields = {"course_id": course, "data": None}
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "student", ["my-sections"], ["course", "sections"], (course,), json_output=True),
        path,
        status=403,
        message="Permission denied (HTTP 403).",
        expected_fields=failure_fields,
        label="RD-15 403 json",
        cookies=cookies,
        secrets=secrets,
        whoami=True,
        body_secret="SECTIONS_403_SECRET",  # pragma: allowlist secret
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "instructor", ["my-sections"], ["course", "sections"], (course,), json_output=True),
        path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=failure_fields,
        label="RD-15 404 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="SECTIONS_404_SECRET",  # pragma: allowlist secret
    )

    bad_course = "bad-SECTIONS_COURSE_SENTINEL"
    for role in ("instructor", "student"):
        for course_arg in (0, bad_course):
            install_routes(tc, {("GET", path): json_reply({"Objects": []})})
            usage = _run_role(
                tc, role, ["my-sections"], ["course", "sections"], (course_arg,), json_output=True
            )
            _assert_usage_json(
                tc,
                usage,
                label=f"RD-15 {role} usage {course_arg}",
                forbidden=[bad_course, "SECTIONS_COURSE_SENTINEL"],
                secrets=secrets,
            )
    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    usage_human = _run_role(
        tc, "instructor", ["my-sections"], ["course", "sections"], (bad_course,)
    )
    _assert_usage_human(
        tc, usage_human, label="RD-15 usage human", forbidden=[bad_course, "SECTIONS_COURSE_SENTINEL"]
    )
    return {"scenarios": 8}


# ---------------------------------------------------------------------------
# RD-16 — group categories and groups
# ---------------------------------------------------------------------------

@case("RD-16", "group categories and groups LP routes, pagination, projection and errors", "RD-16")
def rd_16_groups(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 3202
    cat_path = _lp_path(course, "groupcategories/")
    groups_path = _lp_path(course, f"groupcategories/9/groups/")
    c1 = _with_secrets(
        {
            "GroupCategoryId": 9,
            "Name": "  Category   A ",
            "Description": "  First   category ",
            "SortOrder": 1,
            "Enrollments": [],
            "Groups": [
                {
                    "GroupId": 5,
                    "Name": "Nested   Group",
                    "Password": "NESTED_GROUP_PASSWORD",  # pragma: allowlist secret
                    "Unknown": "NESTED_GROUP_UNKNOWN",
                }
            ],
        }
    )
    c2 = _with_secrets(
        {
            "GroupCategoryId": 10,
            "Name": "password=CATEGORY_NAME_SENTINEL",
            "Description": "\x1b[33m",
            "SortOrder": 10**30,
        }
    )
    c3 = _with_secrets(
        {"GroupCategoryId": 11, "Name": "  Café   Category  ", "Description": "Ok", "SortOrder": 2}
    )
    cat_expected = {
        "course_id": course,
        "data": [
            {
                "GroupCategoryId": 9,
                "Name": "Category A",
                "Description": "First category",
                "SortOrder": 1,
                "Enrollments": [],
                "Groups": [{"GroupId": 5, "Name": "Nested Group"}],
            },
            {"GroupCategoryId": 10, "Name": "", "Description": "", "SortOrder": None},
            {
                "GroupCategoryId": 11,
                "Name": "Café Category",
                "Description": "Ok",
                "SortOrder": 2,
            },
        ],
    }
    cat_forbidden = list(RAW_SECRET_TOKENS) + [
        "CATEGORY_NAME_SENTINEL",
        "NESTED_GROUP_PASSWORD",
        "NESTED_GROUP_UNKNOWN",
    ]
    cat_routes = {
        ("GET", cat_path): _paged(
            {"Objects": [c1, c2], "Next": _next_url(cat_path)},
            {"Objects": [c3]},
        )
    }
    cat_requests = [("GET", cat_path), ("GET", cat_path + "?page=2")]

    g1 = _with_secrets(
        {
            "GroupId": 5,
            "GroupCategoryId": 9,
            "Name": "  Group   One ",
            "Description": "  First   group ",
            "Code": "G1",
            "Enrollments": [
                {
                    "UserId": 1,
                    "DisplayName": "  Ada   Lovelace ",
                    "Email": "ENROLL_EMAIL_SENTINEL",
                    "Login": "ENROLL_LOGIN_SENTINEL",
                    "UserName": "ENROLL_USERNAME_SENTINEL",
                    "Password": "ENROLL_PASSWORD_SENTINEL",  # pragma: allowlist secret
                    "UnknownField": "ENROLL_UNKNOWN_SENTINEL",
                }
            ],
            "MaxUsersPerGroup": 4,
            "AutoEnroll": True,
            "RandomizeEnrollments": False,
            "AllocateAfterExpiry": True,
        }
    )
    g2 = _with_secrets(
        {
            "GroupId": 6,
            "GroupCategoryId": 9,
            "Name": "password=GROUP_NAME_SENTINEL",
            "Description": "\x1b[31m",
            "MaxUsersPerGroup": 10**30,
        }
    )
    groups_expected = {
        "course_id": course,
        "data": [
            {
                "GroupId": 5,
                "GroupCategoryId": 9,
                "Name": "Group One",
                "Description": "First group",
                "Code": "G1",
                "Enrollments": [{"UserId": 1, "DisplayName": "Ada Lovelace"}],
                "MaxUsersPerGroup": 4,
                "AutoEnroll": True,
                "RandomizeEnrollments": False,
                "AllocateAfterExpiry": True,
            },
            {
                "GroupId": 6,
                "GroupCategoryId": 9,
                "Name": "",
                "Description": "",
                "MaxUsersPerGroup": None,
            },
        ],
    }
    groups_forbidden = list(RAW_SECRET_TOKENS) + [
        "GROUP_NAME_SENTINEL",
        "ENROLL_EMAIL_SENTINEL",
        "ENROLL_LOGIN_SENTINEL",
        "ENROLL_USERNAME_SENTINEL",
        "ENROLL_PASSWORD_SENTINEL",
        "ENROLL_UNKNOWN_SENTINEL",
    ]
    groups_routes = {
        ("GET", groups_path): _paged(
            {"Objects": [g1], "Next": _next_url(groups_path, absolute=False)},
            {"Objects": [g2]},
        )
    }
    groups_requests = [("GET", groups_path), ("GET", groups_path + "?page=2")]

    for role in ("instructor", "student"):
        install_routes(tc, cat_routes)
        cat_result = _run_role(
            tc, role, ["group-categories"], ["course", "group-categories"], (course,), json_output=True
        )
        _assert_success_json(
            tc,
            cat_result,
            cat_expected,
            label=f"RD-16 {role} categories json",
            cookies=cookies,
            secrets=secrets,
            requests=cat_requests,
            forbidden=cat_forbidden,
        )
        install_routes(tc, groups_routes)
        groups_result = _run_role(
            tc, role, ["groups"], ["course", "groups"], (course, 9), json_output=True
        )
        _assert_success_json(
            tc,
            groups_result,
            groups_expected,
            label=f"RD-16 {role} groups json",
            cookies=cookies,
            secrets=secrets,
            requests=groups_requests,
            forbidden=groups_forbidden,
        )

    install_routes(tc, cat_routes)
    cat_human = _run_role(
        tc, "instructor", ["group-categories"], ["course", "group-categories"], (course,)
    )
    _assert_human_json(
        tc,
        cat_human,
        cat_expected,
        label="RD-16 categories human",
        cookies=cookies,
        secrets=secrets,
        requests=cat_requests,
        forbidden=cat_forbidden,
    )
    install_routes(tc, groups_routes)
    groups_human = _run_role(
        tc, "instructor", ["groups"], ["course", "groups"], (course, 9)
    )
    _assert_human_json(
        tc,
        groups_human,
        groups_expected,
        label="RD-16 groups human",
        cookies=cookies,
        secrets=secrets,
        requests=groups_requests,
        forbidden=groups_forbidden,
    )

    failure_fields = {"course_id": course, "data": None}
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc, "student", ["group-categories"], ["course", "group-categories"], (course,), json_output=True
        ),
        cat_path,
        status=403,
        message="Permission denied (HTTP 403).",
        expected_fields=failure_fields,
        label="RD-16 categories 403 json",
        cookies=cookies,
        secrets=secrets,
        whoami=True,
        body_secret="CATEGORIES_403_SECRET",  # pragma: allowlist secret gitleaks:allow
    )
    install_routes(
        tc,
        {
            ("GET", groups_path): _paged(
                {"Objects": [g1], "Next": _next_url(groups_path)},
                text_reply("password=GROUPS_PAGE2_SECRET", status=403),
            ),
            **_whoami_route(),
        },
    )
    groups_403 = _run_role(
        tc, "instructor", ["groups"], ["course", "groups"], (course, 9), json_output=True
    )
    _assert_role_failure(
        tc,
        groups_403,
        failure_fields,
        "Permission denied (HTTP 403).",
        label="RD-16 groups page2 403 json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", groups_path), ("GET", groups_path + "?page=2"), ("GET", WHOAMI_PATH)],
        forbidden=["GROUPS_PAGE2_SECRET"],
    )

    bad_category = "bad-CATEGORY_ID_SENTINEL"
    for role in ("instructor", "student"):
        for args_ids in ((course, 0), (course, bad_category)):
            install_routes(tc, {("GET", groups_path): json_reply({"Objects": []})})
            usage = _run_role(
                tc, role, ["groups"], ["course", "groups"], args_ids, json_output=True
            )
            _assert_usage_json(
                tc,
                usage,
                label=f"RD-16 {role} group usage {args_ids}",
                forbidden=[bad_category, "CATEGORY_ID_SENTINEL"],
                secrets=secrets,
            )
    install_routes(tc, {("GET", groups_path): json_reply({"Objects": []})})
    # Missing required category ID is a usage failure before any request.
    missing_category = run_raw(
        tc,
        ["instructor", "groups", str(course), "--json"],
        ["course", "groups", str(course), "--json"],
    )
    _assert_usage_json(tc, missing_category, label="RD-16 missing category json", secrets=secrets)
    install_routes(tc, {("GET", groups_path): json_reply({"Objects": []})})
    human_usage = _run_role(
        tc, "instructor", ["groups"], ["course", "groups"], (course, bad_category)
    )
    _assert_usage_human(
        tc, human_usage, label="RD-16 group usage human", forbidden=[bad_category, "CATEGORY_ID_SENTINEL"]
    )
    return {"scenarios": 12}


# ---------------------------------------------------------------------------
# RD-17 — surveys list and detail
# ---------------------------------------------------------------------------

@case("RD-17", "surveys list/detail projection, pagination, human/JSON and errors", "RD-17")
def rd_17_surveys(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 3203
    list_path = _le_path(course, "surveys/")
    detail_path = _le_path(course, "surveys/77")
    sv1 = _with_secrets(
        {
            "SurveyId": 77,
            "Name": "  Survey   One ",
            "Description": "  First   survey ",
            "IsActive": True,
            "StartDate": "2026-01-01T00:00:00Z",
            "EndDate": "2026-02-01T00:00:00Z",
            "DueDate": None,
            "Instructions": "password=SURVEY_INSTR_SENTINEL",
            "Availability": {"IsHidden": False, "Token": "SURVEY_AVAIL_TOKEN"},
        }
    )
    sv2 = _with_secrets(
        {
            "SurveyId": 78,
            "Name": "password=SURVEY_NAME_SENTINEL",
            "Description": "\x1b[34m",
            "IsActive": False,
        }
    )
    sv3 = _with_secrets({"SurveyId": 79, "Name": "Café   Survey", "IsActive": True})
    list_expected = {
        "course_id": course,
        "data": [
            {
                "SurveyId": 77,
                "Name": "Survey One",
                "Description": "First survey",
                "IsActive": True,
                "StartDate": "2026-01-01T00:00:00Z",
                "EndDate": "2026-02-01T00:00:00Z",
                "DueDate": None,
                "Instructions": "",
                "Availability": {"IsHidden": False},
            },
            {"SurveyId": 78, "Name": "", "Description": "", "IsActive": False},
            {"SurveyId": 79, "Name": "Café Survey", "IsActive": True},
        ],
    }
    list_forbidden = list(RAW_SECRET_TOKENS) + [
        "SURVEY_INSTR_SENTINEL",
        "SURVEY_AVAIL_TOKEN",
        "SURVEY_NAME_SENTINEL",
    ]
    list_routes = {
        ("GET", list_path): _paged(
            {"Objects": [sv1, sv2], "Next": _next_url(list_path)},
            {"Objects": [sv3]},
        )
    }
    list_requests = [("GET", list_path), ("GET", list_path + "?page=2")]

    detail_raw = _with_secrets(
        {
            "SurveyId": 77,
            "Name": "  Survey   Detail ",
            "Description": "  Detail   desc ",
            "IsActive": True,
            "StartDate": "2026-01-01T00:00:00Z",
            "EndDate": "2026-02-01T00:00:00Z",
            "Availability": {
                "StartDate": "2026-01-01T00:00:00Z",
                "EndDate": "2026-02-01T00:00:00Z",
                "EndDateAvailabilityType": 0,
                "Secret": "DETAIL_AVAIL_SECRET",  # pragma: allowlist secret
            },
            "Next": "https://evil.invalid/survey-next",
        }
    )
    detail_expected = {
        "course_id": course,
        "data": {
            "SurveyId": 77,
            "Name": "Survey Detail",
            "Description": "Detail desc",
            "IsActive": True,
            "StartDate": "2026-01-01T00:00:00Z",
            "EndDate": "2026-02-01T00:00:00Z",
            "Availability": {
                "StartDate": "2026-01-01T00:00:00Z",
                "EndDate": "2026-02-01T00:00:00Z",
                "EndDateAvailabilityType": 0,
            },
        },
    }
    detail_forbidden = list(RAW_SECRET_TOKENS) + ["DETAIL_AVAIL_SECRET", "evil.invalid"]

    for role in ("instructor", "student"):
        install_routes(tc, list_routes)
        list_result = _run_role(
            tc, role, ["surveys"], ["survey", "list"], (course,), json_output=True
        )
        _assert_success_json(
            tc,
            list_result,
            list_expected,
            label=f"RD-17 {role} list json",
            cookies=cookies,
            secrets=secrets,
            requests=list_requests,
            forbidden=list_forbidden,
        )
        install_routes(tc, {("GET", detail_path): json_reply(detail_raw)})
        detail_result = _run_role(
            tc, role, ["survey"], ["survey", "show"], (course, 77), json_output=True
        )
        _assert_success_json(
            tc,
            detail_result,
            detail_expected,
            label=f"RD-17 {role} detail json",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", detail_path)],
            forbidden=detail_forbidden,
        )

    install_routes(tc, list_routes)
    list_human = _run_role(tc, "instructor", ["surveys"], ["survey", "list"], (course,))
    _assert_human_json(
        tc,
        list_human,
        list_expected,
        label="RD-17 list human",
        cookies=cookies,
        secrets=secrets,
        requests=list_requests,
        forbidden=list_forbidden,
    )
    install_routes(tc, {("GET", detail_path): json_reply(detail_raw)})
    detail_human = _run_role(tc, "student", ["survey"], ["survey", "show"], (course, 77))
    _assert_human_json(
        tc,
        detail_human,
        detail_expected,
        label="RD-17 detail human",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", detail_path)],
        forbidden=detail_forbidden,
    )

    failure_fields = {"course_id": course, "data": None}
    install_routes(
        tc,
        {
            ("GET", list_path): _paged(
                {"Objects": [sv1], "Next": _next_url(list_path)},
                text_reply("password=SURVEYS_PAGE2_SECRET", status=403),
            ),
            **_whoami_route(),
        },
    )
    page2_403 = _run_role(
        tc, "instructor", ["surveys"], ["survey", "list"], (course,), json_output=True
    )
    _assert_role_failure(
        tc,
        page2_403,
        failure_fields,
        "Permission denied (HTTP 403).",
        label="RD-17 list page2 403 json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", list_path), ("GET", list_path + "?page=2"), ("GET", WHOAMI_PATH)],
        forbidden=["SURVEYS_PAGE2_SECRET"],
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "instructor", ["survey"], ["survey", "show"], (course, 77), json_output=True),
        detail_path,
        status=403,
        message="Permission denied (HTTP 403).",
        expected_fields=failure_fields,
        label="RD-17 detail 403 json",
        cookies=cookies,
        secrets=secrets,
        whoami=True,
        body_secret="SURVEY_DETAIL_403_SECRET",  # pragma: allowlist secret gitleaks:allow
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "student", ["survey"], ["survey", "show"], (course, 77), json_output=True),
        detail_path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=failure_fields,
        label="RD-17 detail 404 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="SURVEY_DETAIL_404_SECRET",  # pragma: allowlist secret gitleaks:allow
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "instructor", ["survey"], ["survey", "show"], (course, 77), json_output=True),
        detail_path,
        status=500,
        message="Remote server error (HTTP 500).",
        expected_fields=failure_fields,
        label="RD-17 detail 500 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="SURVEY_DETAIL_500_SECRET",  # pragma: allowlist secret gitleaks:allow
    )

    bad_survey = "bad-SURVEY_ID_SENTINEL"
    for role in ("instructor", "student"):
        for args_ids in ((0, 77), (course, 0), (course, bad_survey)):
            install_routes(tc, {("GET", detail_path): json_reply(detail_raw)})
            usage = _run_role(
                tc, role, ["survey"], ["survey", "show"], args_ids, json_output=True
            )
            _assert_usage_json(
                tc,
                usage,
                label=f"RD-17 {role} usage {args_ids}",
                forbidden=[bad_survey, "SURVEY_ID_SENTINEL"],
                secrets=secrets,
            )
    install_routes(tc, {("GET", detail_path): json_reply(detail_raw)})
    usage_human = _run_role(tc, "student", ["survey"], ["survey", "show"], (course, bad_survey))
    _assert_usage_human(
        tc, usage_human, label="RD-17 usage human", forbidden=[bad_survey, "SURVEY_ID_SENTINEL"]
    )
    return {"scenarios": 12}


# ---------------------------------------------------------------------------
# RD-18 — checklists list, detail and items
# ---------------------------------------------------------------------------

@case("RD-18", "checklists list/detail/items projection, pagination and errors", "RD-18")
def rd_18_checklists(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 3204
    list_path = _le_path(course, "checklists/")
    show_path = _le_path(course, "checklists/88")
    items_path = _le_path(course, "checklists/88/items/")
    cl1 = _with_secrets(
        {
            "ChecklistId": 88,
            "Name": "  Checklist   One ",
            "Description": "  First   list ",
            "IsActive": True,
            "SortOrder": 1,
            "DueDate": "2026-05-01T00:00:00Z",
            "CategoryId": 4,
            "Availability": {
                "StartDate": "2026-01-01T00:00:00Z",
                "EndDate": None,
                "EndDateAvailabilityType": 0,
                "Secret": "CL_AVAIL_SECRET",  # pragma: allowlist secret
            },
        }
    )
    cl2 = _with_secrets(
        {
            "ChecklistId": 89,
            "Name": "password=CHECKLIST_NAME_SENTINEL",
            "Description": "\x1b[31m",
            "IsActive": False,
            "SortOrder": 10**30,
        }
    )
    cl3 = _with_secrets({"ChecklistId": 90, "Name": "Café   Checklist", "IsActive": True})
    list_expected = {
        "course_id": course,
        "data": [
            {
                "ChecklistId": 88,
                "Name": "Checklist One",
                "Description": "First list",
                "IsActive": True,
                "SortOrder": 1,
                "DueDate": "2026-05-01T00:00:00Z",
                "CategoryId": 4,
                "Availability": {
                    "StartDate": "2026-01-01T00:00:00Z",
                    "EndDate": None,
                    "EndDateAvailabilityType": 0,
                },
            },
            {
                "ChecklistId": 89,
                "Name": "",
                "Description": "",
                "IsActive": False,
                "SortOrder": None,
            },
            {"ChecklistId": 90, "Name": "Café Checklist", "IsActive": True},
        ],
    }
    list_forbidden = list(RAW_SECRET_TOKENS) + ["CL_AVAIL_SECRET", "CHECKLIST_NAME_SENTINEL"]
    list_routes = {
        ("GET", list_path): _paged(
            {"Objects": [cl1, cl2], "Next": _next_url(list_path)},
            {"Objects": [cl3]},
        )
    }
    list_requests = [("GET", list_path), ("GET", list_path + "?page=2")]

    show_raw = _with_secrets(
        {
            "ChecklistId": 88,
            "Name": "  Checklist   Detail ",
            "Description": "  Detail   text ",
            "IsActive": True,
            "DueDate": "2026-05-01T00:00:00Z",
            "CategoryId": 4,
            "Instructions": "  Follow   steps ",
            "ChecklistItems": [{"ChecklistItemId": 1, "Name": "DROPPED"}],
            "Next": "https://evil.invalid/checklist-next",
        }
    )
    show_expected = {
        "course_id": course,
        "data": {
            "ChecklistId": 88,
            "Name": "Checklist Detail",
            "Description": "Detail text",
            "IsActive": True,
            "DueDate": "2026-05-01T00:00:00Z",
            "CategoryId": 4,
            "Instructions": "Follow steps",
        },
    }
    show_forbidden = list(RAW_SECRET_TOKENS) + ["DROPPED", "evil.invalid"]

    it1 = _with_secrets(
        {
            "ChecklistItemId": 501,
            "Name": "  Item   One ",
            "Description": "  First   item ",
            "SortOrder": 1,
            "IsComplete": True,
            "IsLocked": False,
            "CompletionDate": "2026-02-01T00:00:00Z",
            "DueDate": "2026-05-01T00:00:00Z",
            "Status": 2,
            "CategoryId": 4,
            "Identifier": 9001,
        }
    )
    it2 = _with_secrets(
        {
            "ChecklistItemId": 502,
            "Name": "password=ITEM_NAME_SENTINEL",
            "Description": "\x1b[32m",
            "IsComplete": False,
            "SortOrder": 10**30,
        }
    )
    it3 = _with_secrets({"ChecklistItemId": 503, "Name": "Café   Item", "IsComplete": True})
    items_expected = {
        "course_id": course,
        "data": [
            {
                "ChecklistItemId": 501,
                "Name": "Item One",
                "Description": "First item",
                "SortOrder": 1,
                "IsComplete": True,
                "IsLocked": False,
                "CompletionDate": "2026-02-01T00:00:00Z",
                "DueDate": "2026-05-01T00:00:00Z",
                "Status": 2,
                "CategoryId": 4,
                "Identifier": 9001,
            },
            {
                "ChecklistItemId": 502,
                "Name": "",
                "Description": "",
                "IsComplete": False,
                "SortOrder": None,
            },
            {"ChecklistItemId": 503, "Name": "Café Item", "IsComplete": True},
        ],
    }
    items_forbidden = list(RAW_SECRET_TOKENS) + ["ITEM_NAME_SENTINEL"]
    items_routes = {
        ("GET", items_path): _paged(
            {"Objects": [it1, it2], "Next": _next_url(items_path)},
            {"Objects": [it3]},
        )
    }
    items_requests = [("GET", items_path), ("GET", items_path + "?page=2")]

    for role in ("instructor", "student"):
        install_routes(tc, list_routes)
        list_result = _run_role(
            tc, role, ["checklists"], ["checklist", "list"], (course,), json_output=True
        )
        _assert_success_json(
            tc,
            list_result,
            list_expected,
            label=f"RD-18 {role} list json",
            cookies=cookies,
            secrets=secrets,
            requests=list_requests,
            forbidden=list_forbidden,
        )
        install_routes(tc, {("GET", show_path): json_reply(show_raw)})
        show_result = _run_role(
            tc, role, ["checklist"], ["checklist", "show"], (course, 88), json_output=True
        )
        _assert_success_json(
            tc,
            show_result,
            show_expected,
            label=f"RD-18 {role} show json",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", show_path)],
            forbidden=show_forbidden,
        )
        install_routes(tc, items_routes)
        items_result = _run_role(
            tc, role, ["checklist-items"], ["checklist", "items"], (course, 88), json_output=True
        )
        _assert_success_json(
            tc,
            items_result,
            items_expected,
            label=f"RD-18 {role} items json",
            cookies=cookies,
            secrets=secrets,
            requests=items_requests,
            forbidden=items_forbidden,
        )

    for label, routes, run_args, expected in (
        (
            "RD-18 list human",
            list_routes,
            (["checklists"], ["checklist", "list"], (course,)),
            list_expected,
        ),
        (
            "RD-18 show human",
            {("GET", show_path): json_reply(show_raw)},
            (["checklist"], ["checklist", "show"], (course, 88)),
            show_expected,
        ),
        (
            "RD-18 items human",
            items_routes,
            (["checklist-items"], ["checklist", "items"], (course, 88)),
            items_expected,
        ),
    ):
        install_routes(tc, routes)
        ref_leaf, nat_leaf, ids = run_args
        human = _run_role(tc, "instructor", ref_leaf, nat_leaf, ids)
        expected_requests = (
            list_requests
            if label == "RD-18 list human"
            else items_requests
            if label == "RD-18 items human"
            else [("GET", show_path)]
        )
        _assert_human_json(
            tc,
            human,
            expected,
            label=label,
            cookies=cookies,
            secrets=secrets,
            requests=expected_requests,
            forbidden=list_forbidden if label == "RD-18 list human" else items_forbidden if label == "RD-18 items human" else show_forbidden,
        )

    failure_fields = {"course_id": course, "data": None}
    install_routes(
        tc,
        {
            ("GET", items_path): _paged(
                {"Objects": [it1], "Next": _next_url(items_path)},
                text_reply("password=ITEMS_PAGE2_SECRET", status=403),
            ),
            **_whoami_route(),
        },
    )
    items_403 = _run_role(
        tc, "instructor", ["checklist-items"], ["checklist", "items"], (course, 88), json_output=True
    )
    _assert_role_failure(
        tc,
        items_403,
        failure_fields,
        "Permission denied (HTTP 403).",
        label="RD-18 items page2 403 json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", items_path), ("GET", items_path + "?page=2"), ("GET", WHOAMI_PATH)],
        forbidden=["ITEMS_PAGE2_SECRET"],
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "student", ["checklist"], ["checklist", "show"], (course, 88), json_output=True),
        show_path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=failure_fields,
        label="RD-18 show 404 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="CHECKLIST_404_SECRET",  # pragma: allowlist secret
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "instructor", ["checklists"], ["checklist", "list"], (course,), json_output=True),
        list_path,
        status=500,
        message="Remote server error (HTTP 500).",
        expected_fields=failure_fields,
        label="RD-18 list 500 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="CHECKLIST_500_SECRET",  # pragma: allowlist secret
    )

    bad_checklist = "bad-CHECKLIST_ID_SENTINEL"
    for role in ("instructor", "student"):
        for ref_leaf, nat_leaf in (
            (["checklist"], ["checklist", "show"]),
            (["checklist-items"], ["checklist", "items"]),
        ):
            for args_ids in ((course, 0), (course, bad_checklist)):
                install_routes(tc, {("GET", show_path): json_reply(show_raw)})
                usage = _run_role(tc, role, ref_leaf, nat_leaf, args_ids, json_output=True)
                _assert_usage_json(
                    tc,
                    usage,
                    label=f"RD-18 {role} {ref_leaf[0]} usage {args_ids}",
                    forbidden=[bad_checklist, "CHECKLIST_ID_SENTINEL"],
                    secrets=secrets,
                )
    install_routes(tc, {("GET", show_path): json_reply(show_raw)})
    usage_human = _run_role(tc, "instructor", ["checklist"], ["checklist", "show"], (course, bad_checklist))
    _assert_usage_human(
        tc, usage_human, label="RD-18 usage human", forbidden=[bad_checklist, "CHECKLIST_ID_SENTINEL"]
    )
    return {"scenarios": 16}


# ---------------------------------------------------------------------------
# RD-19 — discussion forums, topics, posts and single post
# ---------------------------------------------------------------------------

@case("RD-19", "discussion forums/topics/posts/post routes, projection and errors", "RD-19")
def rd_19_discussions(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course, forum_id, topic_id, post_id = 3205, 21, 31, 41
    forums_path = _le_path(course, "discussions/forums/")
    topics_path = _le_path(course, f"discussions/forums/{forum_id}/topics/")
    posts_path = _le_path(
        course, f"discussions/forums/{forum_id}/topics/{topic_id}/posts/"
    )
    post_path = _le_path(
        course, f"discussions/forums/{forum_id}/topics/{topic_id}/posts/{post_id}"
    )

    f1 = _with_secrets(
        {
            "ForumId": forum_id,
            "Name": "  Forum   One ",
            "Description": "  General   discussion ",
            "IsActive": True,
            "SortOrder": 1,
            "PostingUserDisplayName": "  Ada   Lovelace ",
            "PostingUserEmail": "FORUM_EMAIL_SENTINEL",
            "TotalPostCount": 3,
            "UnreadPostCount": 1,
        }
    )
    f2 = _with_secrets(
        {
            "ForumId": 22,
            "Name": "password=FORUM_NAME_SENTINEL",
            "Description": "\x1b[31m",
            "IsActive": False,
        }
    )
    forums_expected = {
        "course_id": course,
        "data": [
            {
                "ForumId": forum_id,
                "Name": "Forum One",
                "Description": "General discussion",
                "IsActive": True,
                "SortOrder": 1,
                "PostingUserDisplayName": "Ada Lovelace",
                "TotalPostCount": 3,
                "UnreadPostCount": 1,
            },
            {"ForumId": 22, "Name": "", "Description": "", "IsActive": False},
        ],
    }
    forums_forbidden = list(RAW_SECRET_TOKENS) + [
        "FORUM_NAME_SENTINEL",
        "FORUM_EMAIL_SENTINEL",
    ]
    forums_routes = {
        ("GET", forums_path): _paged(
            {"Objects": [f1], "Next": _next_url(forums_path)},
            {"Objects": [f2]},
        )
    }
    forums_requests = [("GET", forums_path), ("GET", forums_path + "?page=2")]

    t1 = _with_secrets(
        {
            "ForumId": forum_id,
            "TopicId": topic_id,
            "Name": "  Topic   One ",
            "Subject": "  Subject   One ",
            "Message": {
                "Text": "  Hello   topic ",
                "Html": "<p>Hello</p>",
                "Password": "TOPIC_MSG_PASSWORD",  # pragma: allowlist secret
            },
            "PostingUserDisplayName": "  Grace   Hopper ",
            "PostingUserId": 9001,
            "DatePosted": "2026-01-02T03:04:05Z",
            "ReplyCount": 2,
            "IsPinned": True,
            "IsApproved": True,
        }
    )
    t2 = _with_secrets(
        {
            "ForumId": forum_id,
            "TopicId": 32,
            "Name": "password=TOPIC_NAME_SENTINEL",
            "Message": {"Text": "\x1b[31m", "Password": "TOPIC_MSG_SECRET"},  # pragma: allowlist secret
            "IsLocked": True,
        }
    )
    topics_expected = {
        "course_id": course,
        "data": [
            {
                "ForumId": forum_id,
                "TopicId": topic_id,
                "Name": "Topic One",
                "Subject": "Subject One",
                "Message": {"Text": "Hello topic", "Html": "<p>Hello</p>"},
                "PostingUserDisplayName": "Grace Hopper",
                "PostingUserId": 9001,
                "DatePosted": "2026-01-02T03:04:05Z",
                "ReplyCount": 2,
                "IsPinned": True,
                "IsApproved": True,
            },
            {
                "ForumId": forum_id,
                "TopicId": 32,
                "Name": "",
                "Message": {"Text": ""},
                "IsLocked": True,
            },
        ],
    }
    topics_forbidden = list(RAW_SECRET_TOKENS) + [
        "TOPIC_NAME_SENTINEL",
        "TOPIC_MSG_PASSWORD",
        "TOPIC_MSG_SECRET",
    ]
    topics_routes = {
        ("GET", topics_path): _paged(
            {"Objects": [t1], "Next": _next_url(topics_path, absolute=False)},
            {"Objects": [t2]},
        )
    }
    topics_requests = [("GET", topics_path), ("GET", topics_path + "?page=2")]

    p1 = _with_secrets(
        {
            "ForumId": forum_id,
            "TopicId": topic_id,
            "PostId": post_id,
            "ParentPostId": None,
            "Subject": "  Subject   One ",
            "Message": {
                "Text": "  Sample   post ",
                "Html": "<p>Sample post</p>",
                "Token": "POST_MSG_TOKEN",
            },
            "PostingUserDisplayName": "  Sample   Student ",
            "PostingUserId": 9002,
            "DatePosted": "2026-01-02T03:04:05Z",
            "AttachmentCount": 1,
            "Files": [
                {
                    "FileId": 8,
                    "FileName": "  answer   file.txt ",
                    "Size": 12,
                    "Secret": "FILE_SECRET_SENTINEL",  # pragma: allowlist secret
                }
            ],
            "IsRead": True,
            "IsFlagged": False,
        }
    )
    p2 = _with_secrets(
        {
            "ForumId": forum_id,
            "TopicId": topic_id,
            "PostId": 42,
            "ParentPostId": post_id,
            "Subject": "password=POST_SUBJECT_SENTINEL",
            "Message": {"Text": "\x1b[32m", "Secret": "POST_MSG_SECRET"},  # pragma: allowlist secret
            "PostingUserDisplayName": "  Reply   Author ",
            "IsPinned": False,
        }
    )
    p1_projected = {
        "ForumId": forum_id,
        "TopicId": topic_id,
        "PostId": post_id,
        "ParentPostId": None,
        "Subject": "Subject One",
        "Message": {"Text": "Sample post", "Html": "<p>Sample post</p>"},
        "PostingUserDisplayName": "Sample Student",
        "PostingUserId": 9002,
        "DatePosted": "2026-01-02T03:04:05Z",
        "AttachmentCount": 1,
        "Files": [{"FileId": 8, "FileName": "answer file.txt", "Size": 12}],
        "IsRead": True,
        "IsFlagged": False,
    }
    p2_projected = {
        "ForumId": forum_id,
        "TopicId": topic_id,
        "PostId": 42,
        "ParentPostId": post_id,
        "Subject": "",
        "Message": {"Text": ""},
        "PostingUserDisplayName": "Reply Author",
        "IsPinned": False,
    }
    posts_expected = {"course_id": course, "data": [p1_projected, p2_projected]}
    posts_forbidden = list(RAW_SECRET_TOKENS) + [
        "POST_SUBJECT_SENTINEL",
        "POST_MSG_TOKEN",
        "POST_MSG_SECRET",
        "FILE_SECRET_SENTINEL",
    ]
    posts_routes = {
        ("GET", posts_path): _paged(
            {"Objects": [p1], "Next": _next_url(posts_path)},
            {"Objects": [p2]},
        )
    }
    posts_requests = [("GET", posts_path), ("GET", posts_path + "?page=2")]

    single_raw = {
        **p1,
        "Next": "https://evil.invalid/post-next",
        "UnknownField": "SINGLE_POST_UNKNOWN_SENTINEL",
    }
    single_expected = {"course_id": course, "data": p1_projected}
    single_forbidden = posts_forbidden + ["SINGLE_POST_UNKNOWN_SENTINEL", "evil.invalid"]

    leaf_specs = (
        (
            ["forums"],
            ["discussion", "forums"],
            (course,),
            forums_routes,
            forums_expected,
            forums_requests,
            forums_forbidden,
        ),
        (
            ["topics"],
            ["discussion", "topics"],
            (course, forum_id),
            topics_routes,
            topics_expected,
            topics_requests,
            topics_forbidden,
        ),
        (
            ["posts"],
            ["discussion", "posts"],
            (course, forum_id, topic_id),
            posts_routes,
            posts_expected,
            posts_requests,
            posts_forbidden,
        ),
        (
            ["post"],
            ["discussion", "post"],
            (course, forum_id, topic_id, post_id),
            {("GET", post_path): json_reply(single_raw)},
            single_expected,
            [("GET", post_path)],
            single_forbidden,
        ),
    )
    for role in ("instructor", "student"):
        for ref_leaf, nat_leaf, ids, routes, expected, expected_requests, forbidden in leaf_specs:
            install_routes(tc, routes)
            result = _run_role(tc, role, ref_leaf, nat_leaf, ids, json_output=True)
            _assert_success_json(
                tc,
                result,
                expected,
                label=f"RD-19 {role} {ref_leaf[0]} json",
                cookies=cookies,
                secrets=secrets,
                requests=expected_requests,
                forbidden=forbidden,
            )
    for ref_leaf, nat_leaf, ids, routes, expected, expected_requests, forbidden in leaf_specs:
        install_routes(tc, routes)
        human = _run_role(tc, "instructor", ref_leaf, nat_leaf, ids)
        _assert_human_json(
            tc,
            human,
            expected,
            label=f"RD-19 {ref_leaf[0]} human",
            cookies=cookies,
            secrets=secrets,
            requests=expected_requests,
            forbidden=forbidden,
        )

    failure_fields = {"course_id": course, "data": None}
    install_routes(
        tc,
        {
            ("GET", topics_path): _paged(
                {"Objects": [t1], "Next": _next_url(topics_path)},
                text_reply("password=TOPICS_PAGE2_SECRET", status=403),
            ),
            **_whoami_route(),
        },
    )
    topics_403 = _run_role(
        tc, "instructor", ["topics"], ["discussion", "topics"], (course, forum_id), json_output=True
    )
    _assert_role_failure(
        tc,
        topics_403,
        failure_fields,
        "Permission denied (HTTP 403).",
        label="RD-19 topics page2 403 json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", topics_path), ("GET", topics_path + "?page=2"), ("GET", WHOAMI_PATH)],
        forbidden=["TOPICS_PAGE2_SECRET"],
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc, "student", ["post"], ["discussion", "post"], (course, forum_id, topic_id, post_id), json_output=True
        ),
        post_path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=failure_fields,
        label="RD-19 post 404 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="POST_404_SECRET",  # pragma: allowlist secret
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc, "instructor", ["post"], ["discussion", "post"], (course, forum_id, topic_id, post_id)
        ),
        post_path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=failure_fields,
        label="RD-19 post 404 human",
        cookies=cookies,
        secrets=secrets,
        body_secret="POST_404_HUMAN_SECRET",  # pragma: allowlist secret
        human=True,
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc, "instructor", ["forums"], ["discussion", "forums"], (course,), json_output=True
        ),
        forums_path,
        status=500,
        message="Remote server error (HTTP 500).",
        expected_fields=failure_fields,
        label="RD-19 forums 500 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="FORUMS_500_SECRET",  # pragma: allowlist secret
    )

    bad_id = "bad-DISCUSSION_ID_SENTINEL"
    hierarchy_cases = (
        (["topics"], ["discussion", "topics"], (course, 0)),
        (["topics"], ["discussion", "topics"], (course, bad_id)),
        (["posts"], ["discussion", "posts"], (course, forum_id, 0)),
        (["posts"], ["discussion", "posts"], (course, forum_id, bad_id)),
        (["post"], ["discussion", "post"], (course, forum_id, topic_id, 0)),
        (["post"], ["discussion", "post"], (course, forum_id, topic_id, bad_id)),
    )
    for role in ("instructor", "student"):
        for ref_leaf, nat_leaf, args_ids in hierarchy_cases:
            install_routes(tc, {("GET", post_path): json_reply(single_raw)})
            usage = _run_role(tc, role, ref_leaf, nat_leaf, args_ids, json_output=True)
            _assert_usage_json(
                tc,
                usage,
                label=f"RD-19 {role} {ref_leaf[0]} usage {args_ids}",
                forbidden=[bad_id, "DISCUSSION_ID_SENTINEL"],
                secrets=secrets,
            )
    install_routes(tc, {("GET", post_path): json_reply(single_raw)})
    usage_human = _run_role(
        tc, "student", ["post"], ["discussion", "post"], (course, forum_id, topic_id, bad_id)
    )
    _assert_usage_human(
        tc, usage_human, label="RD-19 usage human", forbidden=[bad_id, "DISCUSSION_ID_SENTINEL"]
    )
    return {"scenarios": 24}


# ---------------------------------------------------------------------------
# RD-20 — classlist (LE route, single read, email/login omitted)
# ---------------------------------------------------------------------------

@case("RD-20", "classlist LE route, projection omits email/login and errors", "RD-20")
def rd_20_classlist(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 3206
    path = _le_path(course, "classlist/")
    raw_members = [
        _with_secrets(
            {
                "Identifier": 9001,
                "RoleId": 5,
                "ClasslistRoleDisplayName": "  Student  ",
                "Name": "  Ada   Lovelace ",
                "DisplayName": "password=CLASS_DISPLAY_SENTINEL",
                "EntityId": 7,
                "EntityType": "User",
                "LastAccessed": "2026-01-01T00:00:00Z",
                "IsOnline": True,
            }
        ),
        _with_secrets(
            {
                "Identifier": 9002,
                "RoleId": 3,
                "ClasslistRoleDisplayName": "Instructor",
                "Name": "Café   Teacher",
                "DisplayName": "  Grace   Hopper ",
                "EntityId": 8,
                "EntityType": "User",
                "LastAccessed": None,
                "IsOnline": False,
            }
        ),
    ]
    expected = {
        "course_id": course,
        "data": [
            {
                "Identifier": 9001,
                "RoleId": 5,
                "ClasslistRoleDisplayName": "Student",
                "Name": "Ada Lovelace",
                "DisplayName": "",
                "EntityId": 7,
                "EntityType": "User",
                "LastAccessed": "2026-01-01T00:00:00Z",
                "IsOnline": True,
            },
            {
                "Identifier": 9002,
                "RoleId": 3,
                "ClasslistRoleDisplayName": "Instructor",
                "Name": "Café Teacher",
                "DisplayName": "Grace Hopper",
                "EntityId": 8,
                "EntityType": "User",
                "LastAccessed": None,
                "IsOnline": False,
            },
        ],
    }
    forbidden = list(RAW_SECRET_TOKENS) + [
        "CLASS_DISPLAY_SENTINEL",
        '"Email":',
        '"Login":',
        '"UserName":',
    ]
    for role in ("instructor", "student"):
        install_routes(tc, {("GET", path): json_reply(raw_members)})
        result = _run_role(tc, role, ["classlist"], ["classlist"], (course,), json_output=True)
        _assert_success_json(
            tc,
            result,
            expected,
            label=f"RD-20 {role} json",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", path)],
            forbidden=forbidden,
        )
    install_routes(tc, {("GET", path): json_reply(raw_members)})
    human = _run_role(tc, "instructor", ["classlist"], ["classlist"], (course,))
    _assert_human_json(
        tc,
        human,
        expected,
        label="RD-20 instructor human",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
        forbidden=forbidden,
    )

    # Single get_json read ignores Next and still projects allowlisted fields.
    direct_raw = _with_secrets(
        {
            "Identifier": 9003,
            "Name": "  Direct   Member ",
            "Next": "https://evil.invalid/classlist-next",
        }
    )
    install_routes(tc, {("GET", path): json_reply(direct_raw)})
    direct = _run_role(tc, "student", ["classlist"], ["classlist"], (course,), json_output=True)
    _assert_success_json(
        tc,
        direct,
        {"course_id": course, "data": {"Identifier": 9003, "Name": "Direct Member"}},
        label="RD-20 direct dict json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
        forbidden=list(RAW_SECRET_TOKENS) + ["evil.invalid"],
    )
    install_routes(tc, {("GET", path): json_reply([])})
    empty = _run_role(tc, "instructor", ["classlist"], ["classlist"], (course,), json_output=True)
    _assert_success_json(
        tc,
        empty,
        {"course_id": course, "data": []},
        label="RD-20 empty json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
    )

    failure_fields = {"course_id": course, "data": None}
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "instructor", ["classlist"], ["classlist"], (course,), json_output=True),
        path,
        status=403,
        message="Permission denied (HTTP 403).",
        expected_fields=failure_fields,
        label="RD-20 403 json",
        cookies=cookies,
        secrets=secrets,
        whoami=True,
        body_secret="CLASSLIST_403_SECRET",  # pragma: allowlist secret
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(tc, "student", ["classlist"], ["classlist"], (course,), json_output=True),
        path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=failure_fields,
        label="RD-20 404 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="CLASSLIST_404_SECRET",  # pragma: allowlist secret
    )
    bad_course = "bad-CLASSLIST_COURSE_SENTINEL"
    for role in ("instructor", "student"):
        for course_arg in (0, bad_course):
            install_routes(tc, {("GET", path): json_reply(raw_members)})
            usage = _run_role(tc, role, ["classlist"], ["classlist"], (course_arg,), json_output=True)
            _assert_usage_json(
                tc,
                usage,
                label=f"RD-20 {role} usage {course_arg}",
                forbidden=[bad_course, "CLASSLIST_COURSE_SENTINEL"],
                secrets=secrets,
            )
    install_routes(tc, {("GET", path): json_reply(raw_members)})
    usage_human = _run_role(tc, "student", ["classlist"], ["classlist"], (bad_course,))
    _assert_usage_human(
        tc, usage_human, label="RD-20 usage human", forbidden=[bad_course, "CLASSLIST_COURSE_SENTINEL"]
    )
    return {"scenarios": 11}


# ---------------------------------------------------------------------------
# RD-21 — instructor quiz questions (instructor-only leaf)
# ---------------------------------------------------------------------------

@case("RD-21", "instructor quiz questions pagination, projection, role boundary and errors", "RD-21")
def rd_21_instructor_quiz_questions(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course, quiz = 3207, 61
    path = _le_path(course, f"quizzes/{quiz}/questions/")
    q1 = _with_secrets(
        {
            "QuestionId": 501,
            "QuizId": quiz,
            "QuestionTypeId": 3,
            "Name": "  Question   One ",
            "Title": "password=QUESTION_TITLE_SENTINEL",
            "Points": 5,
            "Difficulty": 2,
            "Bonus": 1,
            "Mandatory": True,
            "SectionId": 7,
            "QuestionText": {
                "Text": "  Pick   one ",
                "Html": "<p>Pick one</p>",
                "Password": "NESTED_QT_PASSWORD",  # pragma: allowlist secret
            },
            "QuestionInfo": {
                "QuestionTypeId": 3,
                "Answers": [
                    {
                        "Text": " Four ",
                        "Weight": 100,
                        "IsCorrect": True,
                        "Token": "NESTED_ANSWER_TOKEN",
                    },
                    {
                        "Text": "password=ANSWER_TEXT_SENTINEL",
                        "Weight": 0,
                        "IsCorrect": False,
                    },
                ],
                "Secret": "NESTED_QI_SECRET",  # pragma: allowlist secret
                "Unknown": "NESTED_QI_UNKNOWN",
            },
            "Score": 10**30,
        }
    )
    q2 = _with_secrets(
        {
            "QuestionId": 502,
            "Name": OVERLONG_TEXT,
            "Title": "\x1b[31mcontrol",
            "QuestionText": "password=QT_STRING_SENTINEL",
        }
    )
    item1 = {
        "QuestionId": 501,
        "QuizId": quiz,
        "QuestionTypeId": 3,
        "Name": "Question One",
        "Title": "",
        "Points": 5,
        "Difficulty": 2,
        "Bonus": 1,
        "Mandatory": True,
        "SectionId": 7,
        "QuestionText": {"Text": "Pick one", "Html": "<p>Pick one</p>"},
        "QuestionInfo": {
            "QuestionTypeId": 3,
            "Answers": [
                {"Text": "Four", "Weight": 100, "IsCorrect": True},
                {"Text": "", "Weight": 0, "IsCorrect": False},
            ],
        },
        "Score": None,
    }
    item2 = {"QuestionId": 502, "Name": "", "Title": "", "QuestionText": ""}
    expected = {"course_id": course, "data": [item1, item2]}
    forbidden = list(RAW_SECRET_TOKENS) + [
        "QUESTION_TITLE_SENTINEL",
        "NESTED_QT_PASSWORD",
        "NESTED_ANSWER_TOKEN",
        "NESTED_QI_SECRET",
        "NESTED_QI_UNKNOWN",
        "ANSWER_TEXT_SENTINEL",
        "QT_STRING_SENTINEL",
        OVERLONG_TEXT,
    ]
    routes = {
        ("GET", path): _paged(
            {"Objects": [q1], "Next": _next_url(path)},
            {"Objects": [q2]},
        )
    }
    install_routes(tc, routes)
    result = _run_role(
        tc,
        "instructor",
        ["quiz-questions"],
        ["instructor", "quiz", "questions"],
        (course, quiz),
        json_output=True,
    )
    _assert_success_json(
        tc,
        result,
        expected,
        label="RD-21 instructor json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path), ("GET", path + "?page=2")],
        forbidden=forbidden,
    )
    install_routes(tc, routes)
    human = _run_role(
        tc,
        "instructor",
        ["quiz-questions"],
        ["instructor", "quiz", "questions"],
        (course, quiz),
    )
    _assert_human_json(
        tc,
        human,
        expected,
        label="RD-21 instructor human",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path), ("GET", path + "?page=2")],
        forbidden=forbidden,
    )

    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    empty = _run_role(
        tc,
        "instructor",
        ["quiz-questions"],
        ["instructor", "quiz", "questions"],
        (course, quiz),
        json_output=True,
    )
    _assert_success_json(
        tc,
        empty,
        {"course_id": course, "data": []},
        label="RD-21 empty json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
    )

    failure_fields = {"course_id": course, "data": None}
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc,
            "instructor",
            ["quiz-questions"],
            ["instructor", "quiz", "questions"],
            (course, quiz),
            json_output=True,
        ),
        path,
        status=403,
        message="Permission denied (HTTP 403).",
        expected_fields=failure_fields,
        label="RD-21 403 json",
        cookies=cookies,
        secrets=secrets,
        whoami=True,
        body_secret="QUESTIONS_403_SECRET",  # pragma: allowlist secret gitleaks:allow
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc,
            "instructor",
            ["quiz-questions"],
            ["instructor", "quiz", "questions"],
            (course, quiz),
            json_output=True,
        ),
        path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=failure_fields,
        label="RD-21 404 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="QUESTIONS_404_SECRET",  # pragma: allowlist secret gitleaks:allow
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc,
            "instructor",
            ["quiz-questions"],
            ["instructor", "quiz", "questions"],
            (course, quiz),
            json_output=True,
        ),
        path,
        status=500,
        message="Remote server error (HTTP 500).",
        expected_fields=failure_fields,
        label="RD-21 500 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="QUESTIONS_500_SECRET",  # pragma: allowlist secret gitleaks:allow
    )

    deep: Any = "leaf"
    for _ in range(17):
        deep = [deep]
    install_routes(
        tc,
        {
            ("GET", path): json_reply(
                {"Objects": [_with_secrets({"QuestionId": 503, "QuestionText": {"Text": deep}})]}
            )
        },
    )
    limited = _run_role(
        tc,
        "instructor",
        ["quiz-questions"],
        ["instructor", "quiz", "questions"],
        (course, quiz),
        json_output=True,
    )
    _assert_role_failure(
        tc,
        limited,
        failure_fields,
        "Command failed.",
        label="RD-21 depth limit json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path)],
        forbidden=["RAW_SECRET_SENTINEL"],
    )

    bad_quiz = "bad-QUIZ_QUESTION_SENTINEL"
    for argv_ids in ((0, quiz), (course, 0), (course, bad_quiz)):
        install_routes(tc, {("GET", path): json_reply({"Objects": []})})
        usage = _run_role(
            tc,
            "instructor",
            ["quiz-questions"],
            ["instructor", "quiz", "questions"],
            argv_ids,
            json_output=True,
        )
        _assert_usage_json(
            tc,
            usage,
            label=f"RD-21 usage {argv_ids}",
            forbidden=[bad_quiz, "QUIZ_QUESTION_SENTINEL"],
            secrets=secrets,
        )
    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    usage_human = _run_role(
        tc,
        "instructor",
        ["quiz-questions"],
        ["instructor", "quiz", "questions"],
        (course, bad_quiz),
    )
    _assert_usage_human(
        tc, usage_human, label="RD-21 usage human", forbidden=[bad_quiz, "QUIZ_QUESTION_SENTINEL"]
    )

    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    missing = run_raw(
        tc,
        ["instructor", "quiz-questions", str(course), "--json"],
        ["instructor", "quiz", "questions", str(course), "--json"],
    )
    _assert_usage_json(
        tc,
        missing,
        label="RD-21 missing quiz id json",
        forbidden=["QUIZ_QUESTION_SENTINEL"],
        secrets=secrets,
    )

    # The learner role must not expose the instructor question definition leaf.
    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    wrong_role = run_raw(
        tc,
        ["student", "quiz-questions", str(course), str(quiz), "--json"],
        ["student", "quiz", "questions", str(course), str(quiz), "--json"],
    )
    _assert_usage_json(
        tc,
        wrong_role,
        label="RD-21 student quiz questions json",
        forbidden=["QUIZ_QUESTION_SENTINEL"],
        secrets=secrets,
    )
    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    wrong_role_human = run_raw(
        tc,
        ["student", "quiz-questions", str(course), str(quiz)],
        ["student", "quiz", "questions", str(course), str(quiz)],
    )
    _assert_usage_human(
        tc,
        wrong_role_human,
        label="RD-21 student quiz questions human",
        forbidden=["QUIZ_QUESTION_SENTINEL"],
    )
    return {"scenarios": 15}


# ---------------------------------------------------------------------------
# RD-22 — instructor quiz attempts (instructor-only leaf)
# ---------------------------------------------------------------------------

@case("RD-22", "instructor quiz attempts pagination, projection, role boundary and errors", "RD-22")
def rd_22_instructor_quiz_attempts(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course, quiz = 3208, 62
    path = _le_path(course, f"quizzes/{quiz}/attempts/")
    a1 = _with_secrets(
        {
            "AttemptId": 701,
            "UserId": 9001,
            "AttemptNumber": 1,
            "Score": 8.5,
            "Started": "2026-02-01T10:00:00Z",
            "Completed": "2026-02-01T10:30:00Z",
            "AttemptFeedback": {
                "Text": "  Good   job ",
                "Html": "<p>Good job</p>",
                "Password": "NESTED_AF_PASSWORD",  # pragma: allowlist secret
            },
            "IsPublished": True,
            "FeedbackLastModified": "2026-02-02T00:00:00Z",
            "AttemptDueDate": "2026-02-02T00:00:00Z",
            "AttemptEnforceTimeLimit": True,
            "AttemptSubmissionTimeLimit": 30,
            "AttemptIsSynchronous": False,
        }
    )
    a2 = _with_secrets(
        {
            "AttemptId": 702,
            "UserId": 9001,
            "AttemptNumber": 2,
            "Score": 10**30,
            "Started": "2026-02-02T10:00:00Z",
            "Completed": None,
            "AttemptFeedback": "password=ATTEMPT_FEEDBACK_SENTINEL",
            "IsPublished": False,
        }
    )
    item1 = {
        "AttemptId": 701,
        "UserId": 9001,
        "AttemptNumber": 1,
        "Score": 8.5,
        "Started": "2026-02-01T10:00:00Z",
        "Completed": "2026-02-01T10:30:00Z",
        "AttemptFeedback": {"Text": "Good job", "Html": "<p>Good job</p>"},
        "IsPublished": True,
        "FeedbackLastModified": "2026-02-02T00:00:00Z",
        "AttemptDueDate": "2026-02-02T00:00:00Z",
        "AttemptEnforceTimeLimit": True,
        "AttemptSubmissionTimeLimit": 30,
        "AttemptIsSynchronous": False,
    }
    item2 = {
        "AttemptId": 702,
        "UserId": 9001,
        "AttemptNumber": 2,
        "Score": None,
        "Started": "2026-02-02T10:00:00Z",
        "Completed": None,
        "AttemptFeedback": "",
        "IsPublished": False,
    }
    expected = {"course_id": course, "data": [item1, item2]}
    forbidden = list(RAW_SECRET_TOKENS) + [
        "NESTED_AF_PASSWORD",
        "ATTEMPT_FEEDBACK_SENTINEL",
    ]
    routes = {
        ("GET", path): _paged(
            {"Objects": [a1], "Next": _next_url(path)},
            {"Objects": [a2]},
        )
    }
    install_routes(tc, routes)
    result = _run_role(
        tc,
        "instructor",
        ["quiz-attempts"],
        ["instructor", "quiz", "attempts"],
        (course, quiz),
        json_output=True,
    )
    _assert_success_json(
        tc,
        result,
        expected,
        label="RD-22 instructor json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path), ("GET", path + "?page=2")],
        forbidden=forbidden,
    )
    install_routes(tc, routes)
    human = _run_role(
        tc,
        "instructor",
        ["quiz-attempts"],
        ["instructor", "quiz", "attempts"],
        (course, quiz),
    )
    _assert_human_json(
        tc,
        human,
        expected,
        label="RD-22 instructor human",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path), ("GET", path + "?page=2")],
        forbidden=forbidden,
    )

    failure_fields = {"course_id": course, "data": None}
    install_routes(
        tc,
        {
            ("GET", path): _paged(
                {"Objects": [a1], "Next": _next_url(path)},
                text_reply("password=ATTEMPTS_PAGE2_SECRET", status=403),
            ),
            **_whoami_route(),
        },
    )
    page2 = _run_role(
        tc,
        "instructor",
        ["quiz-attempts"],
        ["instructor", "quiz", "attempts"],
        (course, quiz),
        json_output=True,
    )
    _assert_role_failure(
        tc,
        page2,
        failure_fields,
        "Permission denied (HTTP 403).",
        label="RD-22 page2 403 json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", path), ("GET", path + "?page=2"), ("GET", WHOAMI_PATH)],
        forbidden=["ATTEMPTS_PAGE2_SECRET"],
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc,
            "instructor",
            ["quiz-attempts"],
            ["instructor", "quiz", "attempts"],
            (course, quiz),
            json_output=True,
        ),
        path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=failure_fields,
        label="RD-22 404 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="ATTEMPTS_404_SECRET",  # pragma: allowlist secret
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc,
            "instructor",
            ["quiz-attempts"],
            ["instructor", "quiz", "attempts"],
            (course, quiz),
            json_output=True,
        ),
        path,
        status=500,
        message="Remote server error (HTTP 500).",
        expected_fields=failure_fields,
        label="RD-22 500 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="ATTEMPTS_500_SECRET",  # pragma: allowlist secret
    )

    bad_quiz = "bad-QUIZ_ATTEMPT_SENTINEL"
    for argv_ids in ((0, quiz), (course, 0), (course, bad_quiz)):
        install_routes(tc, {("GET", path): json_reply({"Objects": []})})
        usage = _run_role(
            tc,
            "instructor",
            ["quiz-attempts"],
            ["instructor", "quiz", "attempts"],
            argv_ids,
            json_output=True,
        )
        _assert_usage_json(
            tc,
            usage,
            label=f"RD-22 usage {argv_ids}",
            forbidden=[bad_quiz, "QUIZ_ATTEMPT_SENTINEL"],
            secrets=secrets,
        )
    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    usage_human = _run_role(
        tc,
        "instructor",
        ["quiz-attempts"],
        ["instructor", "quiz", "attempts"],
        (course, bad_quiz),
    )
    _assert_usage_human(
        tc, usage_human, label="RD-22 usage human", forbidden=[bad_quiz, "QUIZ_ATTEMPT_SENTINEL"]
    )
    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    missing = run_raw(
        tc,
        ["instructor", "quiz-attempts", str(course), "--json"],
        ["instructor", "quiz", "attempts", str(course), "--json"],
    )
    _assert_usage_json(
        tc,
        missing,
        label="RD-22 missing quiz id json",
        forbidden=["QUIZ_ATTEMPT_SENTINEL"],
        secrets=secrets,
    )

    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    wrong_role = run_raw(
        tc,
        ["student", "quiz-attempts", str(course), str(quiz), "--json"],
        ["student", "quiz", "attempts", str(course), str(quiz), "--json"],
    )
    _assert_usage_json(
        tc,
        wrong_role,
        label="RD-22 student quiz attempts json",
        forbidden=["QUIZ_ATTEMPT_SENTINEL"],
        secrets=secrets,
    )
    install_routes(tc, {("GET", path): json_reply({"Objects": []})})
    wrong_role_human = run_raw(
        tc,
        ["student", "quiz-attempts", str(course), str(quiz)],
        ["student", "quiz", "attempts", str(course), str(quiz)],
    )
    _assert_usage_human(
        tc,
        wrong_role_human,
        label="RD-22 student quiz attempts human",
        forbidden=["QUIZ_ATTEMPT_SENTINEL"],
    )
    return {"scenarios": 13}


# ---------------------------------------------------------------------------
# RD-23 — instructor assignment submissions (refusal reads no folder)
# ---------------------------------------------------------------------------

@case("RD-23", "instructor assignment submissions projection, 403 refusal without folder read and errors", "RD-23")
def rd_23_instructor_assignment_submissions(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course, folder = 3209, 71
    submissions_path = _le_path(course, f"dropbox/folders/{folder}/submissions/")
    folder_path = _le_path(course, f"dropbox/folders/{folder}")
    raw_submissions = [
        _with_secrets(
            {
                "Entity": {
                    "EntityId": 7,
                    "EntityType": "User",
                    "Password": "NESTED_ENTITY_PASSWORD",  # pragma: allowlist secret
                },
                "Status": 3,
                "Feedback": {
                    "Score": 4,
                    "IsGraded": True,
                    "Feedback": "  Nice   work ",
                    "Token": "NESTED_FEEDBACK_TOKEN",
                },
                "Submissions": [
                    {
                        "Id": 9,
                        "Comment": "  Thanks   ",
                        "Files": [
                            {
                                "FileId": 8,
                                "FileName": "answer.txt",
                                "Email": "NESTED_FILE_EMAIL",
                            }
                        ],
                        "Password": "NESTED_SUBMISSION_PASSWORD",  # pragma: allowlist secret
                    }
                ],
                "SubmittedBy": {
                    "DisplayName": "  Ada   Lovelace ",
                    "Login": "NESTED_LOGIN",
                },
            }
        ),
        _with_secrets(
            {
                "Entity": {"EntityId": 8, "EntityType": "User"},
                "Status": 1,
                "Feedback": {"Score": 10**30, "IsGraded": False},
                "SubmissionDate": "2026-03-01T12:00:00Z",
            }
        ),
    ]
    item1 = {
        "Entity": {"EntityId": 7, "EntityType": "User"},
        "Status": 3,
        "Feedback": {"Score": 4, "IsGraded": True, "Feedback": "Nice work"},
        "Submissions": [
            {
                "Id": 9,
                "Comment": "Thanks",
                "Files": [{"FileId": 8, "FileName": "answer.txt"}],
            }
        ],
        "SubmittedBy": {"DisplayName": "Ada Lovelace"},
    }
    item2 = {
        "Entity": {"EntityId": 8, "EntityType": "User"},
        "Status": 1,
        "Feedback": {"Score": None, "IsGraded": False},
        "SubmissionDate": "2026-03-01T12:00:00Z",
    }
    expected = {"course_id": course, "data": [item1, item2]}
    forbidden = list(RAW_SECRET_TOKENS) + [
        "NESTED_ENTITY_PASSWORD",
        "NESTED_FEEDBACK_TOKEN",
        "NESTED_FILE_EMAIL",
        "NESTED_SUBMISSION_PASSWORD",
        "NESTED_LOGIN",
    ]
    install_routes(tc, {("GET", submissions_path): json_reply(raw_submissions)})
    result = _run_role(
        tc,
        "instructor",
        ["submissions"],
        ["instructor", "assignment", "submissions"],
        (course, folder),
        json_output=True,
    )
    _assert_success_json(
        tc,
        result,
        expected,
        label="RD-23 instructor json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", submissions_path)],
        forbidden=forbidden,
    )
    install_routes(tc, {("GET", submissions_path): json_reply(raw_submissions)})
    human = _run_role(
        tc,
        "instructor",
        ["submissions"],
        ["instructor", "assignment", "submissions"],
        (course, folder),
    )
    _assert_human_json(
        tc,
        human,
        expected,
        label="RD-23 instructor human",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", submissions_path)],
        forbidden=forbidden,
    )

    # A summary object with Next is one projected document, not a paginated list.
    summary_payload = _with_secrets(
        {
            "TotalUsers": 12,
            "TotalUsersWithSubmissions": 3,
            "TotalUsersWithFeedback": 1,
            "Objects": [raw_submissions[0]],
            "Next": "https://evil.invalid/submissions-next",
        }
    )
    install_routes(tc, {("GET", submissions_path): json_reply(summary_payload)})
    summary = _run_role(
        tc,
        "instructor",
        ["submissions"],
        ["instructor", "assignment", "submissions"],
        (course, folder),
        json_output=True,
    )
    _assert_success_json(
        tc,
        summary,
        {
            "course_id": course,
            "data": {
                "TotalUsers": 12,
                "TotalUsersWithSubmissions": 3,
                "TotalUsersWithFeedback": 1,
            },
        },
        label="RD-23 summary object json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", submissions_path)],
        forbidden=list(RAW_SECRET_TOKENS) + ["evil.invalid"],
    )

    # A 403 refusal must not read the folder or turn into an empty success.
    closed_folder = json_reply(
        {"Availability": {"EndDate": "2026-03-05T18:29:00.000Z", "EndDateAvailabilityType": 0}}
    )
    refusal_routes = {
        ("GET", submissions_path): text_reply(
            "password=SUBMISSIONS_403_SECRET https://lighthouse.manipal.edu/private", status=403  # gitleaks:allow
        ),
        ("GET", folder_path): closed_folder,
        **_whoami_route(),
    }
    failure_fields = {"course_id": course, "data": None}
    refusal_forbidden = [
        "SUBMISSIONS_403_SECRET",
        "https://lighthouse.manipal.edu/private",
        "Brightspace refused",
        "assignment closed",
    ]
    install_routes(tc, refusal_routes)
    refused = _run_role(
        tc,
        "instructor",
        ["submissions"],
        ["instructor", "assignment", "submissions"],
        (course, folder),
        json_output=True,
    )
    _assert_role_failure(
        tc,
        refused,
        failure_fields,
        "Permission denied (HTTP 403).",
        label="RD-23 403 json no folder read",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", submissions_path), ("GET", WHOAMI_PATH)],
        forbidden=refusal_forbidden,
    )
    install_routes(tc, refusal_routes)
    refused_human = _run_role(
        tc,
        "instructor",
        ["submissions"],
        ["instructor", "assignment", "submissions"],
        (course, folder),
    )
    _assert_role_failure(
        tc,
        refused_human,
        failure_fields,
        "Permission denied (HTTP 403).",
        label="RD-23 403 human no folder read",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", submissions_path), ("GET", WHOAMI_PATH)],
        forbidden=refusal_forbidden,
        human=True,
    )

    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc,
            "instructor",
            ["submissions"],
            ["instructor", "assignment", "submissions"],
            (course, folder),
            json_output=True,
        ),
        submissions_path,
        status=404,
        message="Not found (HTTP 404).",
        expected_fields=failure_fields,
        label="RD-23 404 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="SUBMISSIONS_404_SECRET",  # pragma: allowlist secret gitleaks:allow
    )
    _assert_http_failure(
        tc,
        lambda: _run_role(
            tc,
            "instructor",
            ["submissions"],
            ["instructor", "assignment", "submissions"],
            (course, folder),
            json_output=True,
        ),
        submissions_path,
        status=500,
        message="Remote server error (HTTP 500).",
        expected_fields=failure_fields,
        label="RD-23 500 json",
        cookies=cookies,
        secrets=secrets,
        body_secret="SUBMISSIONS_500_SECRET",  # pragma: allowlist secret gitleaks:allow
    )

    bad_folder = "bad-SUBMISSIONS_FOLDER_SENTINEL"
    for argv_ids in ((0, folder), (course, 0), (course, bad_folder)):
        install_routes(tc, {("GET", submissions_path): json_reply(raw_submissions)})
        usage = _run_role(
            tc,
            "instructor",
            ["submissions"],
            ["instructor", "assignment", "submissions"],
            argv_ids,
            json_output=True,
        )
        _assert_usage_json(
            tc,
            usage,
            label=f"RD-23 usage {argv_ids}",
            forbidden=[bad_folder, "SUBMISSIONS_FOLDER_SENTINEL"],
            secrets=secrets,
        )
    install_routes(tc, {("GET", submissions_path): json_reply(raw_submissions)})
    usage_human = _run_role(
        tc,
        "instructor",
        ["submissions"],
        ["instructor", "assignment", "submissions"],
        (course, bad_folder),
    )
    _assert_usage_human(
        tc,
        usage_human,
        label="RD-23 usage human",
        forbidden=[bad_folder, "SUBMISSIONS_FOLDER_SENTINEL"],
    )
    install_routes(tc, {("GET", submissions_path): json_reply(raw_submissions)})
    missing = run_raw(
        tc,
        ["instructor", "submissions", str(course), "--json"],
        ["instructor", "assignment", "submissions", str(course), "--json"],
    )
    _assert_usage_json(
        tc,
        missing,
        label="RD-23 missing folder id json",
        forbidden=["SUBMISSIONS_FOLDER_SENTINEL"],
        secrets=secrets,
    )

    install_routes(tc, {("GET", submissions_path): json_reply(raw_submissions)})
    wrong_role = run_raw(
        tc,
        ["student", "submissions", str(course), str(folder), "--json"],
        ["student", "assignment", "submissions", str(course), str(folder), "--json"],
    )
    _assert_usage_json(
        tc,
        wrong_role,
        label="RD-23 student submissions json",
        forbidden=["SUBMISSIONS_FOLDER_SENTINEL"],
        secrets=secrets,
    )
    install_routes(tc, {("GET", submissions_path): json_reply(raw_submissions)})
    wrong_role_human = run_raw(
        tc,
        ["student", "submissions", str(course), str(folder)],
        ["student", "assignment", "submissions", str(course), str(folder)],
    )
    _assert_usage_human(
        tc,
        wrong_role_human,
        label="RD-23 student submissions human",
        forbidden=["SUBMISSIONS_FOLDER_SENTINEL"],
    )
    return {"scenarios": 15}


# ---------------------------------------------------------------------------
# RD-24 — student assignment history and closed-folder 403 message
# ---------------------------------------------------------------------------

@case("RD-24", "student assignment history, closed-folder 403 message and refusal boundaries", "RD-24")
def rd_24_student_assignment_history(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course, folder = 3210, 72
    history_path = _le_path(course, f"dropbox/folders/{folder}/submissions/mysubmissions/")
    folder_path = _le_path(course, f"dropbox/folders/{folder}")
    PAST = "2026-03-05T18:29:00.000Z"
    OFFSET_PAST = "2026-03-05T23:59:00+05:30"
    closed_message = (
        "Brightspace refused this (HTTP 403): the assignment closed on 2026-03-05 18:29 UTC and "
        "restricts access after that, so its submissions and feedback cannot be read here. "
        f"Check released grades with: lighthouse grades {course}"
    )

    def run_history(*, json_output: bool = True, **kwargs: Any):
        return _run_role(
            tc,
            "student",
            ["assignment-history"],
            ["student", "assignment", "history"],
            (course, folder),
            json_output=json_output,
            **kwargs,
        )

    raw_history = [
        _with_secrets(
            {
                "Entity": {
                    "EntityId": 7,
                    "EntityType": "User",
                    "Password": "NESTED_ENTITY_PASSWORD",
                },
                "Status": 3,
                "Feedback": {
                    "Score": 4,
                    "IsGraded": True,
                    "Feedback": "  Nice   work ",
                    "Password": "NESTED_FEEDBACK_PASSWORD",  # pragma: allowlist secret
                    "Token": "NESTED_FEEDBACK_TOKEN",
                },
                "Submissions": [
                    {
                        "Id": 9,
                        "Comment": "password=HISTORY_COMMENT_SENTINEL",
                        "Files": [
                            {
                                "FileId": 8,
                                "FileName": "answer.txt",
                                "Email": "NESTED_FILE_EMAIL",
                            }
                        ],
                        "Password": "NESTED_SUBMISSION_PASSWORD",
                    }
                ],
                "SubmissionDate": "2026-03-01T12:00:00Z",
            }
        ),
        _with_secrets(
            {
                "Entity": {"EntityId": 8, "EntityType": "User"},
                "Status": 1,
                "Feedback": {"Score": 10**30, "IsGraded": False, "Feedback": "\x1b[0mreset"},
                "Submissions": [],
            }
        ),
    ]
    item1 = {
        "Entity": {"EntityId": 7, "EntityType": "User"},
        "Status": 3,
        "Feedback": {"Score": 4, "IsGraded": True, "Feedback": "Nice work"},
        "Submissions": [
            {
                "Id": 9,
                "Comment": "",
                "Files": [{"FileId": 8, "FileName": "answer.txt"}],
            }
        ],
        "SubmissionDate": "2026-03-01T12:00:00Z",
    }
    item2 = {
        "Entity": {"EntityId": 8, "EntityType": "User"},
        "Status": 1,
        "Feedback": {"Score": None, "IsGraded": False, "Feedback": ""},
        "Submissions": [],
    }
    expected = {"course_id": course, "data": [item1, item2]}
    forbidden = list(RAW_SECRET_TOKENS) + [
        "NESTED_ENTITY_PASSWORD",
        "NESTED_FEEDBACK_PASSWORD",
        "NESTED_FEEDBACK_TOKEN",
        "NESTED_FILE_EMAIL",
        "NESTED_SUBMISSION_PASSWORD",
        "HISTORY_COMMENT_SENTINEL",
    ]
    install_routes(tc, {("GET", history_path): json_reply(raw_history)})
    result = run_history(json_output=True)
    _assert_success_json(
        tc,
        result,
        expected,
        label="RD-24 student json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", history_path)],
        forbidden=forbidden,
    )
    install_routes(tc, {("GET", history_path): json_reply(raw_history)})
    human = run_history(json_output=False)
    _assert_human_json(
        tc,
        human,
        expected,
        label="RD-24 student human",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", history_path)],
        forbidden=forbidden,
    )

    single = _with_secrets(
        {
            "Entity": {"EntityId": 7, "EntityType": "User"},
            "Status": 3,
            "Feedback": {"Score": 4, "IsGraded": True},
            "Objects": [raw_history[0]],
            "Next": "https://evil.invalid/history-next",
        }
    )
    install_routes(tc, {("GET", history_path): json_reply(single)})
    single_result = run_history(json_output=True)
    _assert_success_json(
        tc,
        single_result,
        {
            "course_id": course,
            "data": {
                "Entity": {"EntityId": 7, "EntityType": "User"},
                "Status": 3,
                "Feedback": {"Score": 4, "IsGraded": True},
            },
        },
        label="RD-24 single object json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", history_path)],
        forbidden=list(RAW_SECRET_TOKENS) + ["evil.invalid"],
    )

    failure_fields = {"course_id": course, "data": None}
    submissions_403 = text_reply(
        "password=HISTORY_403_SECRET https://lighthouse.manipal.edu/private", status=403
    )
    whoami_reply = json_reply({"Identifier": WHOAMI_ID})
    closed_folder = json_reply(
        {"Availability": {"EndDate": PAST, "EndDateAvailabilityType": 0}}
    )
    base_forbidden = [
        "HISTORY_403_SECRET",
        "https://lighthouse.manipal.edu/private",
    ]
    closed_requests = [
        ("GET", history_path),
        ("GET", WHOAMI_PATH),
        ("GET", folder_path),
    ]

    # Closed with access restricted after the end date: fixed message in UTC.
    install_routes(
        tc,
        {
            ("GET", history_path): submissions_403,
            ("GET", folder_path): closed_folder,
            ("GET", WHOAMI_PATH): whoami_reply,
        },
    )
    closed_json = run_history(json_output=True)
    _assert_role_failure(
        tc,
        closed_json,
        failure_fields,
        closed_message,
        label="RD-24 closed json",
        cookies=cookies,
        secrets=secrets,
        requests=closed_requests,
        forbidden=base_forbidden,
    )
    install_routes(
        tc,
        {
            ("GET", history_path): submissions_403,
            ("GET", folder_path): json_reply(
                {"Availability": {"EndDate": OFFSET_PAST, "EndDateAvailabilityType": 0}}
            ),
            ("GET", WHOAMI_PATH): whoami_reply,
        },
    )
    closed_human = run_history(json_output=False)
    _assert_role_failure(
        tc,
        closed_human,
        failure_fields,
        closed_message,
        label="RD-24 closed offset human",
        cookies=cookies,
        secrets=secrets,
        requests=closed_requests,
        forbidden=base_forbidden,
        human=True,
    )

    # Any other availability or unreadable folder keeps the original 403.
    folder_403 = text_reply("password=FOLDER_403_SECRET", status=403)
    folder_redirect = Reply(
        status=302,
        headers={
            "Content-Type": "text/plain; charset=utf-8",
            "Location": "https://lighthouse.manipal.edu/elsewhere",
        },
        body=b"",
    )
    denied_variants: list[tuple[str, Any, list[tuple[str, str]], list[str]]] = [
        (
            "type-one",
            {"Availability": {"EndDate": PAST, "EndDateAvailabilityType": 1}},
            closed_requests,
            [],
        ),
        (
            "type-two",
            {"Availability": {"EndDate": PAST, "EndDateAvailabilityType": 2}},
            closed_requests,
            [],
        ),
        (
            "type-string",
            {"Availability": {"EndDate": PAST, "EndDateAvailabilityType": "0"}},
            closed_requests,
            [],
        ),
        (
            "type-false",
            {"Availability": {"EndDate": PAST, "EndDateAvailabilityType": False}},
            closed_requests,
            [],
        ),
        (
            "type-missing",
            {"Availability": {"EndDate": PAST}},
            closed_requests,
            [],
        ),
        (
            "future",
            {"Availability": {"EndDate": "2999-01-01T00:00:00Z", "EndDateAvailabilityType": 0}},
            closed_requests,
            [],
        ),
        (
            "end-null",
            {"Availability": {"EndDate": None, "EndDateAvailabilityType": 0}},
            closed_requests,
            [],
        ),
        (
            "end-naive",
            {"Availability": {"EndDate": "2026-03-05T18:29:00", "EndDateAvailabilityType": 0}},
            closed_requests,
            [],
        ),
        (
            "end-date-only",
            {"Availability": {"EndDate": "2026-03-05", "EndDateAvailabilityType": 0}},
            closed_requests,
            [],
        ),
        (
            "end-overlong",
            {
                "Availability": {
                    "EndDate": PAST + " " * 40,
                    "EndDateAvailabilityType": 0,
                }
            },
            closed_requests,
            [],
        ),
        (
            "end-secret",
            {
                "Availability": {
                    "EndDate": "password=HISTORY_DATE_SENTINEL",
                    "EndDateAvailabilityType": 0,
                }
            },
            closed_requests,
            ["HISTORY_DATE_SENTINEL"],
        ),
        (
            "end-min-overflow",
            {
                "Availability": {
                    "EndDate": "0001-01-01T00:00:00+01:00",
                    "EndDateAvailabilityType": 0,
                }
            },
            closed_requests,
            [],
        ),
        (
            "end-max-offset",
            {
                "Availability": {
                    "EndDate": "9999-12-31T23:59:00-01:00",
                    "EndDateAvailabilityType": 0,
                }
            },
            closed_requests,
            [],
        ),
        ("availability-null", {"Availability": None}, closed_requests, []),
        ("availability-string", {"Availability": "x"}, closed_requests, []),
        ("folder-list", [PAST], closed_requests, []),
        (
            "folder-403",
            folder_403,
            [
                ("GET", history_path),
                ("GET", WHOAMI_PATH),
                ("GET", folder_path),
                ("GET", WHOAMI_PATH),
            ],
            ["FOLDER_403_SECRET"],
        ),
        (
            "folder-malformed",
            text_reply("not json", status=200),
            closed_requests,
            [],
        ),
        ("folder-redirect", folder_redirect, closed_requests, []),
    ]
    for label, folder_reply, expected_requests, extra_forbidden in denied_variants:
        route_reply = folder_reply if isinstance(folder_reply, Reply) else json_reply(folder_reply)
        install_routes(
            tc,
            {
                ("GET", history_path): submissions_403,
                ("GET", folder_path): route_reply,
                ("GET", WHOAMI_PATH): whoami_reply,
            },
        )
        denied = run_history(json_output=True)
        _assert_role_failure(
            tc,
            denied,
            failure_fields,
            "Permission denied (HTTP 403).",
            label=f"RD-24 denied {label}",
            cookies=cookies,
            secrets=secrets,
            requests=expected_requests,
            forbidden=[*base_forbidden, "FOLDER_403_SECRET", *extra_forbidden],
        )

    install_routes(
        tc,
        {
            ("GET", history_path): submissions_403,
            ("GET", folder_path): json_reply(
                {"Availability": {"EndDate": PAST, "EndDateAvailabilityType": 1}}
            ),
            ("GET", WHOAMI_PATH): whoami_reply,
        },
    )
    denied_human = run_history(json_output=False)
    _assert_role_failure(
        tc,
        denied_human,
        failure_fields,
        "Permission denied (HTTP 403).",
        label="RD-24 denied human",
        cookies=cookies,
        secrets=secrets,
        requests=closed_requests,
        forbidden=base_forbidden,
        human=True,
    )

    for status, message, body_secret, label in (
        (404, "Not found (HTTP 404).", "HISTORY_404_SECRET", "404"),
        (500, "Remote server error (HTTP 500).", "HISTORY_500_SECRET", "500"),
    ):
        install_routes(
            tc,
            {
                ("GET", history_path): text_reply(f"password={body_secret}", status=status),
                ("GET", folder_path): closed_folder,
            },
        )
        result_status = run_history(json_output=True)
        _assert_role_failure(
            tc,
            result_status,
            failure_fields,
            message,
            label=f"RD-24 {label} json no folder read",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", history_path)],
            forbidden=[body_secret],
        )
    install_routes(
        tc,
        {
            ("GET", history_path): text_reply("password=HISTORY_404_HUMAN_SECRET", status=404),
            ("GET", folder_path): closed_folder,
        },
    )
    not_found_human = run_history(json_output=False)
    _assert_role_failure(
        tc,
        not_found_human,
        failure_fields,
        "Not found (HTTP 404).",
        label="RD-24 404 human no folder read",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", history_path)],
        forbidden=["HISTORY_404_HUMAN_SECRET"],
        human=True,
    )

    # A transport failure keeps the network error and reads no folder.
    def drop_connection(_request: Any) -> Any:
        raise ConnectionResetError("synthetic connection reset")

    install_routes(
        tc,
        {
            ("GET", history_path): drop_connection,
            ("GET", folder_path): closed_folder,
        },
    )
    network_result = run_history(json_output=True, timeout=45)
    _assert_role_failure(
        tc,
        network_result,
        failure_fields,
        "Network error. Check your connection and try again.",
        label="RD-24 network json no folder read",
        cookies=cookies,
        secrets=secrets,
        forbidden=base_forbidden,
    )
    if not network_result.requests:
        raise AssertionError("RD-24 network json: no request was recorded")
    assert_requests(
        network_result,
        [("GET", history_path)] * len(network_result.requests),
        "RD-24 network json no folder read",
        cookies=cookies,
    )

    bad_folder = "bad-HISTORY_FOLDER_SENTINEL"
    for argv_ids in ((0, folder), (course, 0), (course, bad_folder)):
        install_routes(tc, {("GET", history_path): json_reply(raw_history)})
        usage = _run_role(
            tc,
            "student",
            ["assignment-history"],
            ["student", "assignment", "history"],
            argv_ids,
            json_output=True,
        )
        _assert_usage_json(
            tc,
            usage,
            label=f"RD-24 usage {argv_ids}",
            forbidden=[bad_folder, "HISTORY_FOLDER_SENTINEL"],
            secrets=secrets,
        )
    install_routes(tc, {("GET", history_path): json_reply(raw_history)})
    usage_human = _run_role(
        tc,
        "student",
        ["assignment-history"],
        ["student", "assignment", "history"],
        (course, bad_folder),
    )
    _assert_usage_human(
        tc,
        usage_human,
        label="RD-24 usage human",
        forbidden=[bad_folder, "HISTORY_FOLDER_SENTINEL"],
    )
    install_routes(tc, {("GET", history_path): json_reply(raw_history)})
    missing = run_raw(
        tc,
        ["student", "assignment-history", str(course), "--json"],
        ["student", "assignment", "history", str(course), "--json"],
    )
    _assert_usage_json(
        tc,
        missing,
        label="RD-24 missing folder id json",
        forbidden=["HISTORY_FOLDER_SENTINEL"],
        secrets=secrets,
    )

    install_routes(tc, {("GET", history_path): json_reply(raw_history)})
    wrong_role = run_raw(
        tc,
        ["instructor", "assignment-history", str(course), str(folder), "--json"],
        ["instructor", "assignment", "history", str(course), str(folder), "--json"],
    )
    _assert_usage_json(
        tc,
        wrong_role,
        label="RD-24 instructor assignment history json",
        forbidden=["HISTORY_FOLDER_SENTINEL"],
        secrets=secrets,
    )
    install_routes(tc, {("GET", history_path): json_reply(raw_history)})
    wrong_role_human = run_raw(
        tc,
        ["instructor", "assignment-history", str(course), str(folder)],
        ["instructor", "assignment", "history", str(course), str(folder)],
    )
    _assert_usage_human(
        tc,
        wrong_role_human,
        label="RD-24 instructor assignment history human",
        forbidden=["HISTORY_FOLDER_SENTINEL"],
    )
    return {"scenarios": 36}


# ---------------------------------------------------------------------------
# RD-25 — role group usage, help and lazy reference imports
# ---------------------------------------------------------------------------

def _assert_reference_help_is_lazy(tc: TargetCase, role: str) -> None:
    """The Python reference must print role help without loading HTTP modules."""
    code = (
        "import sys\n"
        "from lighthouse_cli.cli import cli\n"
        "try:\n"
        f"    cli([{role!r}, '--help'])\n"
        "except SystemExit as exc:\n"
        "    assert exc.code == 0, exc.code\n"
        "else:\n"
        "    raise AssertionError('role help did not exit')\n"
        "assert 'requests' not in sys.modules, 'requests loaded for role help'\n"
        "assert 'lighthouse_cli.api' not in sys.modules, 'api loaded for role help'\n"
    )
    mark = tc.fixture.state.snapshot()
    completed = subprocess.run(
        [sys.executable, "-B", "-c", code],
        cwd=str(tc.cwd),
        env=tc.build_env(),
        capture_output=True,
        text=True,
        timeout=20,
    )
    if tc.fixture.state.since(mark):
        raise AssertionError(f"RD-25 {role} help module check made an HTTP request")
    if completed.returncode != 0:
        raise AssertionError(
            f"RD-25 {role} help module check failed: {completed.stderr[-400:]!r}"
        )


@case("RD-25", "role group usage, help and lazy reference imports", "RD-25")
def rd_25_role_group_usage_help(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    for role in ("instructor", "student"):
        install_routes(tc, {})
        help_result = run_raw(tc, [role, "--help"], [role, "--help"])
        expect_exit(help_result, 0, f"RD-25 {role} help")
        expect_no_stderr(help_result, f"RD-25 {role} help")
        if "Usage: " not in help_result.stdout:
            raise AssertionError(f"RD-25 {role} help lacks a Usage line")
        wrapper = f"{role.capitalize()} assessment workflows and submission records."
        if wrapper not in help_result.stdout:
            raise AssertionError(f"RD-25 {role} help lacks the role summary: {wrapper!r}")
        assert_requests(help_result, [], f"RD-25 {role} help")
        if not tc.is_native:
            _assert_reference_help_is_lazy(tc, role)

    for role in ("instructor", "student"):
        bad_option = f"--bogus-ROLE_OPTION_{role.upper()}_SENTINEL"
        bad_command = f"unknown-ROLE_COMMAND_{role.upper()}_SENTINEL"
        json_cases = (
            (
                [role, bad_option, "quizzes", "12", "--json"],
                f"RD-25 {role} unknown option json",
                [bad_option, "ROLE_OPTION", "SENTINEL"],
            ),
            (
                [role, bad_command, "--json"],
                f"RD-25 {role} unknown command json",
                [bad_command, "ROLE_COMMAND", "SENTINEL"],
            ),
        )
        for argv, label, forbidden_tokens in json_cases:
            install_routes(tc, {})
            result = run_raw(tc, argv, argv)
            _assert_usage_json(
                tc,
                result,
                label=label,
                forbidden=forbidden_tokens,
                secrets=secrets,
            )
        human_cases = (
            (
                [role, bad_option, "quizzes", "12"],
                f"RD-25 {role} unknown option human",
                [bad_option, "ROLE_OPTION", "SENTINEL"],
            ),
            (
                [role, bad_command],
                f"RD-25 {role} unknown command human",
                [bad_command, "ROLE_COMMAND", "SENTINEL"],
            ),
        )
        for argv, label, forbidden_tokens in human_cases:
            install_routes(tc, {})
            result = run_raw(tc, argv, argv)
            _assert_usage_human(tc, result, label=label, forbidden=forbidden_tokens)

    role_commands = (
        (
            "instructor",
            ["quiz-questions"],
            ["instructor", "quiz", "questions"],
            "QUIZ_QUESTION",
        ),
        (
            "instructor",
            ["quiz-attempts"],
            ["instructor", "quiz", "attempts"],
            "QUIZ_ATTEMPT",
        ),
        (
            "instructor",
            ["submissions"],
            ["instructor", "assignment", "submissions"],
            "SUBMISSIONS",
        ),
        (
            "student",
            ["assignment-history"],
            ["student", "assignment", "history"],
            "HISTORY",
        ),
    )
    course = 3210
    for role, ref_leaf, native_leaf, token in role_commands:
        install_routes(tc, {})
        missing = run_raw(
            tc,
            [role, *ref_leaf, str(course), "--json"],
            [*native_leaf, str(course), "--json"],
        )
        _assert_usage_json(
            tc,
            missing,
            label=f"RD-25 {role} {' '.join(ref_leaf)} missing id json",
            forbidden=[token],
            secrets=secrets,
        )
    return {"scenarios": 14}


# __END_CASES__


__all__ = ["CASES"]
