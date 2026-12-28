"""Reference comparison cases for RD-01..RD-10 (non-role reads)."""
from __future__ import annotations

from typing import Any

from .support import (
    ENROLLMENTS_PATH,
    ORIGIN,
    WHOAMI_PATH,
    TargetCase,
    assert_error_line,
    assert_failure_payload,
    assert_human_canonical_contains,
    assert_human_contains,
    assert_json_doc_equals,
    assert_no_secrets_in_result,
    assert_requests,
    assert_requests_unordered,
    canonical_message,
    case_registry,
    enrollment,
    enrollment_page,
    expect_no_stderr,
    expect_stdout_empty,
    install_routes,
    json_reply,
    objects_page,
    parse_failure,
    parse_success,
    parse_usage_failure,
    run_announcement_list,
    run_assignment_list,
    run_calendar_list,
    run_grade_list,
    run_quiz_list,
    run_quiz_show,
    run_raw,
    seed_cookies,
    text_reply,
)

CASES, case = case_registry()


def _api_path(course_id: int | str, suffix: str) -> str:
    return f"/d2l/api/le/1.93/{course_id}/{suffix.lstrip('/')}"


def _assert_reference_payload_fields(
    tc: TargetCase, raw_doc: Any, expected: dict[str, Any], label: str
) -> None:
    assert_failure_payload(tc, raw_doc, expected, label)


def _assert_ref_failure(
    tc: TargetCase,
    result: Any,
    expected_fields: dict[str, Any],
    expected_message: str,
    label: str,
) -> Any:
    raw_doc, message = parse_failure(tc, result, label)
    if message != canonical_message(expected_message):
        raise AssertionError(f"{label}: failure message mismatch: {message!r} != {expected_message!r}")
    _assert_reference_payload_fields(tc, raw_doc, expected_fields, label)
    return raw_doc


def _assert_json_doc_with_exit(
    tc: TargetCase,
    result: Any,
    expected: Any,
    label: str,
    *,
    exit_code: int,
) -> Any:
    doc = parse_success(tc, result, label, exit_code=exit_code)
    if doc != expected:
        raise AssertionError(f"{label}: JSON document mismatch: {doc!r} != {expected!r}")
    return doc


def _assert_human_failure(
    result: Any,
    expected_error_line: str,
    label: str,
    *,
    exit_code: int = 1,
) -> None:
    if result.exit_code != exit_code:
        raise AssertionError(
            f"{label}: expected exit {exit_code}, got {result.exit_code}; "
            f"stdout={result.stdout[:400]!r} stderr={result.stderr[:400]!r}"
        )
    assert_error_line(result, expected_error_line, label)
    if result.stdout != "":
        raise AssertionError(f"{label}: expected empty human stdout, got {result.stdout[:400]!r}")


# ---------------------------------------------------------------------------
# RD-01 — single-course grades
# ---------------------------------------------------------------------------

@case("RD-01", "single-course grades projection, pagination, human/JSON and failures", "RD-01")
def rd_01_grades_single(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 2001
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    values_page2 = f"{ORIGIN}{values_path}?page=2"
    schema = [
        {"Id": 10, "Name": "Quiz 1", "Weight": "10%", "GradeType": "Numeric", "MaxPoints": 100},
        {"Id": "11", "Name": "password=GRADE_SECRET", "Weight": "20%", "GradeType": "Letter", "MaxPoints": "50"},
        {"Id": 12, "Name": "Essay", "Weight": 25, "GradeType": "Numeric", "MaxPoints": None},
        {"Id": 13, "Name": "Hidden", "Weight": "", "GradeType": "", "MaxPoints": "not-a-number"},
        {"Id": 14, "Name": "No value yet", "Weight": "5%", "GradeType": "Numeric", "MaxPoints": 10},
        {"Id": 15, "Name": "  Multi   spaced  ", "Weight": True, "GradeType": 123, "MaxPoints": "5"},
        {"Id": 0, "Name": "Dropped zero"},
        {"Id": True, "Name": "Dropped bool"},
        {"Id": "not-a-number", "Name": "Dropped text"},
        {"Id": -4, "Name": "Dropped negative"},
        None,
        "not-a-record",
        {"Id": 20, "Name": "Page two only", "Weight": "1%", "GradeType": "Numeric", "MaxPoints": 20},
    ]
    values_page_1 = objects_page(
        [
            {"GradeObjectIdentifier": 10, "PointsNumerator": 80, "PointsDenominator": 100},
            {"GradeObjectIdentifier": "11", "PointsNumerator": "7.5", "PointsDenominator": 10},
            {"GradeObjectId": 12, "PointsNumerator": "10.0", "PointsDenominator": 0},
            {"GradeObjectIdentifier": 13, "PointsNumerator": "not-numeric", "PointsDenominator": "10"},
            {"GradeObjectIdentifier": 0, "PointsNumerator": 99, "PointsDenominator": 100},
            {"GradeObjectIdentifier": True, "PointsNumerator": 99, "PointsDenominator": 100},
            {"GradeObjectIdentifier": "../12", "PointsNumerator": 99, "PointsDenominator": 100},
            None,
        ],
        next_url=values_page2,
    )
    values_page_2 = objects_page(
        [
            {"GradeObjectIdentifier": 20, "PointsNumerator": 9, "PointsDenominator": 90},
            {"GradeObjectIdentifier": 14, "PointsNumerator": None, "PointsDenominator": None},
        ]
    )
    def values_route(request: Any) -> Any:
        if request.query == "page=2":
            return json_reply(values_page_2)
        if request.query == "":
            return json_reply(values_page_1)
        return text_reply("unexpected grades page query", status=500)

    routes = {
        ("GET", schema_path): json_reply(schema),
        ("GET", values_path): values_route,
    }
    install_routes(tc, routes)

    result = run_grade_list(tc, str(course), json_output=True)
    expect_no_stderr(result, "RD-01 grades json")
    expected = {
        "course_id": course,
        "grades": [
            {"name": "Quiz 1", "weight": "10%", "grade": "80/100", "type": "Numeric"},
            {"name": "", "weight": "20%", "grade": "7.5/10", "type": "Letter"},
            {"name": "Essay", "weight": 25, "grade": "10/–", "type": "Numeric"},
            {"name": "Hidden", "weight": "", "grade": "–/10", "type": ""},
            {"name": "No value yet", "weight": "5%", "grade": "–/10", "type": "Numeric"},
            {"name": "Multi spaced", "weight": "", "grade": "–/5", "type": ""},
            {"name": "Page two only", "weight": "1%", "grade": "9/90", "type": "Numeric"},
        ],
    }
    assert_json_doc_equals(tc, result, expected, "RD-01 grades json")
    assert_requests(
        result,
        [("GET", schema_path), ("GET", values_path), ("GET", values_path + "?page=2")],
        "RD-01 grades json",
        cookies=cookies,
    )
    assert_no_secrets_in_result(result, secrets, "RD-01 grades json")

    install_routes(tc, routes)
    human = run_grade_list(tc, str(course))
    expect_no_stderr(human, "RD-01 grades human")
    assert_human_contains(
        human,
        [
            "Grades – 2001",
            "Item",
            "Grade",
            "Weight",
            "Type",
            "Quiz 1",
            "80/100",
            "Multi spaced",
            "–/5",
            "Page two only",
            "9/90",
        ],
        "RD-01 grades human",
    )
    if "GRADE_SECRET" in human.stdout or "GRADE_SECRET" in human.stderr:
        raise AssertionError("RD-01 grades human leaked a secret-shaped name")
    assert_requests(
        human,
        [("GET", schema_path), ("GET", values_path), ("GET", values_path + "?page=2")],
        "RD-01 grades human",
        cookies=cookies,
    )

    # Empty schema still fetches both endpoints and renders quiet empty JSON/human paths.
    install_routes(
        tc,
        {
            ("GET", schema_path): json_reply([]),
            ("GET", values_path): json_reply(objects_page([])),
        },
    )
    empty_json = run_grade_list(tc, str(course), json_output=True)
    expect_no_stderr(empty_json, "RD-01 grades empty json")
    assert_json_doc_equals(
        tc, empty_json, {"course_id": course, "grades": []}, "RD-01 grades empty json"
    )
    assert_requests(
        empty_json,
        [("GET", schema_path), ("GET", values_path)],
        "RD-01 grades empty json",
        cookies=cookies,
    )

    install_routes(
        tc,
        {
            ("GET", schema_path): json_reply([]),
            ("GET", values_path): json_reply(objects_page([])),
        },
    )
    empty_human = run_grade_list(tc, str(course))
    expect_no_stderr(empty_human, "RD-01 grades empty human")
    if empty_human.exit_code != 0 or empty_human.stdout != "No grades found for this course.\n":
        raise AssertionError(
            "RD-01 grades empty human mismatch: "
            f"exit={empty_human.exit_code} stdout={empty_human.stdout!r} stderr={empty_human.stderr[:300]!r}"
        )

    # Endpoint failure: single JSON document, safe message, only first request.
    install_routes(
        tc,
        {
            ("GET", schema_path): text_reply(
                "Internal error password=SERVER_GRADE_SECRET at https://lighthouse.manipal.edu/private",
                status=500,
            )
        },
    )
    failed_json = run_grade_list(tc, str(course), json_output=True)
    _assert_ref_failure(
        tc,
        failed_json,
        {"course_id": course, "grades": []},
        "Remote server error (HTTP 500).",
        "RD-01 grades failure json",
    )
    if "Warning: failed to fetch grades: Remote server error (HTTP 500)." != canonical_message(
        failed_json.stderr.strip().splitlines()[-1]
    ):
        raise AssertionError(f"RD-01 grades failure json stderr mismatch: {failed_json.stderr[:300]!r}")
    assert_requests(
        failed_json, [("GET", schema_path)], "RD-01 grades failure json", cookies=cookies
    )
    _assert_absent(failed_json, ["SERVER_GRADE_SECRET", "https://lighthouse.manipal.edu/private"], "RD-01 grades failure json")
    assert_no_secrets_in_result(failed_json, secrets, "RD-01 grades failure json")

    # Human endpoint failure exits 1 with empty stdout.
    install_routes(
        tc,
        {("GET", schema_path): text_reply("Internal error", status=500)},
    )
    failed_human = run_grade_list(tc, str(course))
    _assert_human_failure(
        failed_human,
        "Warning: failed to fetch grades: Remote server error (HTTP 500).",
        "RD-01 grades failure human",
    )

    # Unknown course name resolves through enrollments and never echoes the selector.
    selector = "missing-GRADE_SECRET-selector"
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course, "Algorithms", "ALG101")])
            )
        },
    )
    missing_json = run_grade_list(tc, selector, json_output=True)
    _assert_ref_failure(
        tc,
        missing_json,
        {"course_id": None, "grades": []},
        "Course not found. Run: lighthouse courses",
        "RD-01 grades missing course json",
    )
    assert_requests(
        missing_json,
        [("GET", ENROLLMENTS_PATH)],
        "RD-01 grades missing course json",
        cookies=cookies,
    )
    _assert_absent(
        missing_json,
        [selector, "GRADE_SECRET"],
        "RD-01 grades missing course json",
    )
    if selector in missing_json.stderr:
        raise AssertionError("RD-01 grades missing course json stderr echoed selector")

    # Missing session: fixed session-expiry error before any network request.
    tc.cookie_file.unlink()
    install_routes(
        tc,
        {("GET", schema_path): json_reply([])},
    )
    expired_json = run_grade_list(tc, str(course), json_output=True)
    _assert_ref_failure(
        tc,
        expired_json,
        {"course_id": course, "grades": []},
        "Session expired. Run: lighthouse auth login",
        "RD-01 grades session expired json",
    )
    assert_requests(expired_json, [], "RD-01 grades session expired json")
    if "Error: Session expired. Run: lh auth login" != canonical_message(
        expired_json.stderr.strip().splitlines()[-1]
    ):
        raise AssertionError(f"RD-01 grades session expired stderr mismatch: {expired_json.stderr[:300]!r}")

    expired_human = run_grade_list(tc, str(course))
    _assert_human_failure(
        expired_human,
        "Error: Session expired. Run: lighthouse auth login",
        "RD-01 grades session expired human",
    )
    assert_requests(expired_human, [], "RD-01 grades session expired human")

    return {"scenarios": 8}


def _assert_absent(result: Any, fragments: list[str], label: str) -> None:
    for fragment in fragments:
        if fragment in result.stdout or fragment in result.stderr:
            raise AssertionError(f"{label}: output unexpectedly contained {fragment!r}")


# ---------------------------------------------------------------------------
# RD-02 — all-course grade fanout
# ---------------------------------------------------------------------------

def _grade_routes(
    course: int,
    *,
    schema: Any,
    values_pages: list[Any] | None = None,
) -> dict[tuple[str, str], Any]:
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    if values_pages is None:
        values_pages = [objects_page([])]

    def values_route(request: Any) -> Any:
        if request.query == "":
            return json_reply(values_pages[0])
        for index, page in enumerate(values_pages[1:], start=2):
            if request.query == f"page={index}":
                return json_reply(page)
        return text_reply("unexpected values page", status=500)

    return {
        ("GET", schema_path): json_reply(schema),
        ("GET", values_path): values_route,
    }


@case("RD-02", "all-course grades fanout, sorted JSON, grouped human and roster budget", "RD-02")
def rd_02_grades_all(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    enrollments = enrollment_page(
        [
            enrollment(3002, "Second Course", "C2"),
            enrollment(3001, "password=COURSE_SECRET", "C1"),
            enrollment(3002, "Duplicate second course", "C2DUP"),
            enrollment(3003, "Section Only", "SEC", type_code="Course Section"),
            {"OrgUnit": {"Id": 0, "Name": "Zero"}},
            None,
        ]
    )
    routes: dict[tuple[str, str], Any] = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollments),
    }
    routes.update(
        _grade_routes(
            3001,
            schema=[
                {"Id": 1, "Name": "Quiz A", "Weight": "50%", "GradeType": "Numeric", "MaxPoints": 10}
            ],
            values_pages=[
                objects_page(
                    [{"GradeObjectIdentifier": 1, "PointsNumerator": 8, "PointsDenominator": 10}]
                )
            ],
        )
    )
    routes.update(_grade_routes(3002, schema=[]))
    install_routes(tc, routes)

    result = run_grade_list(tc, json_output=True)
    expect_no_stderr(result, "RD-02 grades all json")
    expected = [
        {
            "course_id": 3001,
            "grades": [
                {"name": "Quiz A", "weight": "50%", "grade": "8/10", "type": "Numeric"}
            ],
        },
        {"course_id": 3002, "grades": []},
    ]
    assert_json_doc_equals(tc, result, expected, "RD-02 grades all json")
    assert_requests_unordered(
        result,
        [
            ("GET", ENROLLMENTS_PATH),
            ("GET", _api_path(3001, "grades/")),
            ("GET", _api_path(3001, "grades/values/myGradeValues/")),
            ("GET", _api_path(3002, "grades/")),
            ("GET", _api_path(3002, "grades/values/myGradeValues/")),
        ],
        "RD-02 grades all json",
        cookies=cookies,
    )
    _assert_absent(result, ["COURSE_SECRET", "Duplicate second course"], "RD-02 grades all json")
    assert_no_secrets_in_result(result, secrets, "RD-02 grades all json")

    install_routes(tc, routes)
    human = run_grade_list(tc)
    expect_no_stderr(human, "RD-02 grades all human")
    if human.exit_code != 0:
        raise AssertionError(f"RD-02 grades all human exited {human.exit_code}")
    assert_human_canonical_contains(
        human,
        ["Grades – Course-3001", "Quiz A", "8/10"],
        "RD-02 grades all human",
    )
    _assert_absent(
        human,
        ["COURSE_SECRET", "Second Course", "Duplicate second course", "Grades – 3002"],
        "RD-02 grades all human",
    )

    # Per-course failure is retained with exit 1 while valid siblings still render.
    failing_enrollments = enrollment_page(
        [enrollment(4002, "Broken", "B"), enrollment(4001, "Healthy", "H")]
    )
    fail_routes: dict[tuple[str, str], Any] = {
        ("GET", ENROLLMENTS_PATH): json_reply(failing_enrollments),
        ("GET", _api_path(4002, "grades/")): text_reply(
            "password=SERVER_FAIL_SECRET https://lighthouse.manipal.edu/private", status=500
        ),
    }
    fail_routes.update(
        _grade_routes(
            4001,
            schema=[
                {"Id": 5, "Name": "Lab", "Weight": "100%", "GradeType": "Numeric", "MaxPoints": 20}
            ],
            values_pages=[
                objects_page(
                    [{"GradeObjectIdentifier": 5, "PointsNumerator": 18, "PointsDenominator": 20}]
                )
            ],
        )
    )
    install_routes(tc, fail_routes)
    failed_json = run_grade_list(tc, json_output=True)
    failed_expected = [
        {
            "course_id": 4001,
            "grades": [{"name": "Lab", "weight": "100%", "grade": "18/20", "type": "Numeric"}],
        },
        {"course_id": 4002, "grades": [], "error": "Remote server error (HTTP 500)."},
    ]
    _assert_json_doc_with_exit(
        tc,
        failed_json,
        failed_expected,
        "RD-02 grades all partial failure json",
        exit_code=1,
    )
    if "Warning: failed to fetch grades: Remote server error (HTTP 500)." not in failed_json.stderr:
        raise AssertionError(
            f"RD-02 grades all partial failure json stderr mismatch: {failed_json.stderr[:400]!r}"
        )
    _assert_absent(
        failed_json,
        ["SERVER_FAIL_SECRET", "https://lighthouse.manipal.edu/private"],
        "RD-02 grades all partial failure json",
    )
    assert_requests_unordered(
        failed_json,
        [
            ("GET", ENROLLMENTS_PATH),
            ("GET", _api_path(4002, "grades/")),
            ("GET", _api_path(4001, "grades/")),
            ("GET", _api_path(4001, "grades/values/myGradeValues/")),
        ],
        "RD-02 grades all partial failure json",
        cookies=cookies,
    )

    install_routes(tc, fail_routes)
    failed_human = run_grade_list(tc)
    if failed_human.exit_code != 1:
        raise AssertionError(f"RD-02 grades all partial failure human exited {failed_human.exit_code}")
    if "Warning: failed to fetch grades: Remote server error (HTTP 500)." not in failed_human.stderr:
        raise AssertionError(
            f"RD-02 grades all partial failure human stderr mismatch: {failed_human.stderr[:400]!r}"
        )
    assert_human_contains(
        failed_human,
        ["Grades – Healthy", "Lab", "18/20"],
        "RD-02 grades all partial failure human",
        exit_code=1,
    )

    # A normalized worker-side fetch failure (invalid pagination shape) is secret-safe.
    normalized_routes: dict[tuple[str, str], Any] = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([enrollment(5001, "Normalized", "N")])),
        ("GET", _api_path(5001, "grades/")): json_reply([]),
        ("GET", _api_path(5001, "grades/values/myGradeValues/")): json_reply(
            {"Objects": "password=PAG_SECRET", "Next": "https://lighthouse.manipal.edu/private"}
        ),
    }
    install_routes(tc, normalized_routes)
    normalized = run_grade_list(tc, json_output=True)
    normalized_expected = [
        {
            "course_id": 5001,
            "grades": [],
            "error": "Network error. Check your connection and try again.",
        }
    ]
    _assert_json_doc_with_exit(
        tc,
        normalized,
        normalized_expected,
        "RD-02 grades all normalized failure",
        exit_code=1,
    )
    _assert_absent(
        normalized,
        ["PAG_SECRET", "https://lighthouse.manipal.edu/private"],
        "RD-02 grades all normalized failure",
    )

    # More than 100 courses is rejected before any per-course request.
    over_budget = enrollment_page(
        [enrollment(10000 + index, f"Course {index}", f"C{index}") for index in range(1, 102)]
    )
    budget_routes = {("GET", ENROLLMENTS_PATH): json_reply(over_budget)}
    install_routes(tc, budget_routes)
    budget_json = run_grade_list(tc, json_output=True)
    budget_message = (
        "All-course reads are limited to 100 courses; found 101. "
        "Specify COURSE_ID to narrow the request."
    )
    _assert_json_doc_with_exit(
        tc,
        budget_json,
        [{"course_id": None, "grades": [], "error": budget_message}],
        "RD-02 grades all budget json",
        exit_code=1,
    )
    assert_error_line(budget_json, f"Error: {budget_message}", "RD-02 grades all budget json")
    assert_requests(budget_json, [("GET", ENROLLMENTS_PATH)], "RD-02 grades all budget json", cookies=cookies)

    install_routes(tc, budget_routes)
    budget_human = run_grade_list(tc)
    _assert_human_failure(budget_human, f"Error: {budget_message}", "RD-02 grades all budget human")
    assert_requests(budget_human, [("GET", ENROLLMENTS_PATH)], "RD-02 grades all budget human", cookies=cookies)

    # A 35-course roster stays within the fanout budget.
    roster_ids = [7001 + index for index in range(35)]
    roster_enrollments = enrollment_page(
        [enrollment(course, f"Roster {course}", f"R{course}") for course in reversed(roster_ids)]
    )
    roster_routes: dict[tuple[str, str], Any] = {
        ("GET", ENROLLMENTS_PATH): json_reply(roster_enrollments)
    }
    expected_requests: list[tuple[str, str]] = [("GET", ENROLLMENTS_PATH)]
    for course in roster_ids:
        roster_routes.update(_grade_routes(course, schema=[]))
        expected_requests.append(("GET", _api_path(course, "grades/")))
        expected_requests.append(("GET", _api_path(course, "grades/values/myGradeValues/")))
    install_routes(tc, roster_routes)
    roster = run_grade_list(tc, json_output=True)
    expect_no_stderr(roster, "RD-02 grades all 35 roster")
    expected_roster = [{"course_id": course, "grades": []} for course in roster_ids]
    assert_json_doc_equals(tc, roster, expected_roster, "RD-02 grades all 35 roster")
    if roster.exit_code != 0:
        raise AssertionError("RD-02 grades all 35 roster did not exit 0")
    assert_requests_unordered(
        roster,
        expected_requests,
        "RD-02 grades all 35 roster",
        cookies=cookies,
    )

    # Empty roster is a quiet success in both JSON and human modes.
    empty_routes = {("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([]))}
    install_routes(tc, empty_routes)
    empty_json = run_grade_list(tc, json_output=True)
    expect_no_stderr(empty_json, "RD-02 grades all empty json")
    assert_json_doc_equals(tc, empty_json, [], "RD-02 grades all empty json")
    assert_requests(empty_json, [("GET", ENROLLMENTS_PATH)], "RD-02 grades all empty json", cookies=cookies)

    install_routes(tc, empty_routes)
    empty_human = run_grade_list(tc)
    expect_no_stderr(empty_human, "RD-02 grades all empty human")
    if empty_human.exit_code != 0:
        raise AssertionError(f"RD-02 grades all empty human exited {empty_human.exit_code}")
    expect_stdout_empty(empty_human, "RD-02 grades all empty human")

    return {"scenarios": 8}


# ---------------------------------------------------------------------------
# RD-03 — announcements
# ---------------------------------------------------------------------------

@case("RD-03", "announcements allowlist projection, pagination, human/JSON and failures", "RD-03")
def rd_03_announcements(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 2001
    news_path = _api_path(course, "news/")
    page1 = objects_page(
        [
            {
                "Id": 100,
                "Title": "First",
                "Body": {"Html": "<b>Hello</b> &amp; <i>world</i>", "Text": "fallback"},
                "CreatedDate": "2025-01-02T03:04:05Z",
                "Attachments": [
                    {"Id": 7, "FileName": "notes.pdf", "Size": 2048, "Type": "File", "Secret": "x"},
                    {"Id": "8", "FileName": "", "Size": 0, "Type": "Link"},
                    {"Id": 0, "FileName": "bad"},
                    {"Id": 9, "FileName": "password=ATT_SECRET", "Size": 1},
                    {"Id": 10, "FileName": "ok.txt", "Size": True},
                    {"Id": 11, "FileName": "ok.txt", "Size": 1, "Type": "password=ATT_SECRET"},
                    {"Id": 12, "FileName": "fine.txt", "Size": 1, "Type": ""},
                    "not-an-attachment",
                    None,
                ],
                "Secret": "ANN_SECRET_FIELD",  # pragma: allowlist secret
            },
            {
                "Id": "101",
                "Title": "password=ANN_TITLE_SECRET",
                "Body": "Plain text body",
                "CreatedDate": "bad\x1b",
                "Attachments": "not-a-list",
            },
            {"Unknown": "only"},
            {"Id": 0},
            {},
            None,
            "not-a-record",
        ],
        next_url=f"{ORIGIN}{news_path}?page=2",
    )
    page2 = objects_page(
        [
            {
                "Id": 103,
                "Title": "Second page",
                "Body": {"Html": {"deep": "ignored"}, "Text": "Text sibling"},
                "CreatedDate": "2025-02-03T00:00:00Z",
            }
        ]
    )

    def news_route(request: Any) -> Any:
        if request.query == "":
            return json_reply(page1)
        if request.query == "page=2":
            return json_reply(page2)
        return text_reply("unexpected news page", status=500)

    routes = {("GET", news_path): news_route}
    install_routes(tc, routes)
    result = run_announcement_list(tc, str(course), json_output=True)
    expect_no_stderr(result, "RD-03 announcements json")
    expected = {
        "course_id": course,
        "announcements": [
            {
                "Id": 100,
                "Title": "First",
                "Body": "<b>Hello</b> &amp; <i>world</i>",
                "CreatedDate": "2025-01-02T03:04:05Z",
                "Attachments": [
                    {"Id": 7, "FileName": "notes.pdf", "Size": 2048, "Type": "File"},
                    {"Id": 8, "FileName": "", "Size": 0, "Type": "Link"},
                    {"Id": 12, "FileName": "fine.txt", "Size": 1, "Type": ""},
                ],
            },
            {
                "Id": 101,
                "Title": "",
                "Body": "Plain text body",
                "CreatedDate": None,
                "Attachments": [],
            },
            {"Id": None},
            {"Id": 103, "Title": "Second page", "Body": "Text sibling", "CreatedDate": "2025-02-03T00:00:00Z"},
        ],
    }
    assert_json_doc_equals(tc, result, expected, "RD-03 announcements json")
    assert_requests(
        result,
        [("GET", news_path), ("GET", news_path + "?page=2")],
        "RD-03 announcements json",
        cookies=cookies,
    )
    _assert_absent(
        result,
        ["ATT_SECRET", "ANN_SECRET_FIELD", "ANN_TITLE_SECRET", "Unknown"],
        "RD-03 announcements json",
    )
    assert_no_secrets_in_result(result, secrets, "RD-03 announcements json")

    install_routes(tc, routes)
    human = run_announcement_list(tc, str(course))
    expect_no_stderr(human, "RD-03 announcements human")
    assert_human_contains(
        human,
        [
            "📢 2001",
            "[2025-01-02T03:04] First",
            "Hello & world",
            "📎 notes.pdf (2 KB)",
            "📎  (0 KB)",
            "[—] ",
            "Plain text body",
            "[2025-02-03T00:00] Second page",
            "Text sibling",
        ],
        "RD-03 announcements human",
    )
    _assert_absent(
        human,
        ["ATT_SECRET", "ANN_SECRET_FIELD", "ANN_TITLE_SECRET", "<b>Hello</b>"],
        "RD-03 announcements human",
    )

    # Name-substring resolution fetches enrollments then news.
    resolved_enrollments = enrollment_page([enrollment(course, "Algorithms", "ALG101")])
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(resolved_enrollments),
            ("GET", news_path): json_reply(objects_page([])),
        },
    )
    resolved = run_announcement_list(tc, "algo", json_output=True)
    expect_no_stderr(resolved, "RD-03 announcements resolved json")
    assert_json_doc_equals(
        tc, resolved, {"course_id": course, "announcements": []}, "RD-03 announcements resolved json"
    )
    assert_requests(
        resolved,
        [("GET", ENROLLMENTS_PATH), ("GET", news_path)],
        "RD-03 announcements resolved json",
        cookies=cookies,
    )

    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(resolved_enrollments),
            ("GET", news_path): json_reply(objects_page([])),
        },
    )
    resolved_human = run_announcement_list(tc, "algo")
    expect_no_stderr(resolved_human, "RD-03 announcements resolved human")
    if (
        resolved_human.exit_code != 0
        or resolved_human.stdout != "No announcements found for this course.\n"
    ):
        raise AssertionError(
            "RD-03 announcements empty human mismatch: "
            f"exit={resolved_human.exit_code} stdout={resolved_human.stdout!r}"
        )

    # All-course JSON is sorted deterministically; empty courses stay quiet in human.
    all_routes: dict[tuple[str, str], Any] = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(2102, "Two"), enrollment(2101, "One")])
        ),
        ("GET", _api_path(2101, "news/")): json_reply(
            objects_page([{"Id": 1, "Title": "Course one news"}])
        ),
        ("GET", _api_path(2102, "news/")): json_reply(objects_page([])),
    }
    install_routes(tc, all_routes)
    all_json = run_announcement_list(tc, json_output=True)
    expect_no_stderr(all_json, "RD-03 announcements all json")
    assert_json_doc_equals(
        tc,
        all_json,
        [
            {"course_id": 2101, "announcements": [{"Id": 1, "Title": "Course one news"}]},
            {"course_id": 2102, "announcements": []},
        ],
        "RD-03 announcements all json",
    )
    assert_requests_unordered(
        all_json,
        [
            ("GET", ENROLLMENTS_PATH),
            ("GET", _api_path(2101, "news/")),
            ("GET", _api_path(2102, "news/")),
        ],
        "RD-03 announcements all json",
        cookies=cookies,
    )

    install_routes(tc, all_routes)
    all_human = run_announcement_list(tc)
    expect_no_stderr(all_human, "RD-03 announcements all human")
    assert_human_contains(
        all_human,
        ["📢 One", "[—] Course one news"],
        "RD-03 announcements all human",
    )
    _assert_absent(all_human, ["📢 Two"], "RD-03 announcements all human")

    # Endpoint failure: one JSON document and safe warning.
    forbidden_routes = {
        ("GET", news_path): text_reply("password=NEWS_SECRET https://lighthouse.manipal.edu/x", status=403),
        ("GET", WHOAMI_PATH): json_reply({"Identifier": "synthetic-user"}),
    }
    install_routes(tc, forbidden_routes)
    failed = run_announcement_list(tc, str(course), json_output=True)
    _assert_ref_failure(
        tc,
        failed,
        {"course_id": course, "announcements": []},
        "Permission denied (HTTP 403).",
        "RD-03 announcements failure json",
    )
    if "Warning: failed to fetch announcements: Permission denied (HTTP 403)." not in failed.stderr:
        raise AssertionError(
            f"RD-03 announcements failure json stderr mismatch: {failed.stderr[:400]!r}"
        )
    _assert_absent(failed, ["NEWS_SECRET", "https://lighthouse.manipal.edu/x"], "RD-03 announcements failure json")
    assert_requests(
        failed,
        [("GET", news_path), ("GET", WHOAMI_PATH)],
        "RD-03 announcements failure json",
        cookies=cookies,
    )

    install_routes(tc, forbidden_routes)
    failed_human = run_announcement_list(tc, str(course))
    _assert_human_failure(
        failed_human,
        "Warning: failed to fetch announcements: Permission denied (HTTP 403).",
        "RD-03 announcements failure human",
    )

    return {"scenarios": 7}


# ---------------------------------------------------------------------------
# RD-04 — calendar
# ---------------------------------------------------------------------------

@case("RD-04", "calendar event projection, identifiers, human dates and failures", "RD-04")
def rd_04_calendar(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 2001
    calendar_path = _api_path(course, "calendar/events/")
    page1 = objects_page(
        [
            {
                "CalendarEventId": 500,
                "Id": "abc_DEF-1",
                "Title": "Lecture",
                "OrgUnitName": "Course One",
                "StartDateTime": "2025-03-04T05:06:07Z",
                "EndDateTime": "2025-03-04T06:00:00+00:00",
                "Nested": {"Secret": "NESTED_CAL_SECRET"},  # pragma: allowlist secret
                "Secret": "CAL_SECRET",  # pragma: allowlist secret
            },
            {
                "CalendarEventId": "501",
                "Title": "password=CAL_TITLE_SECRET",
                "OrgUnitName": "bad\tname",
                "StartDateTime": "bad\x1b",
                "EndDateTime": "2025-03-05T00:00:00Z",
            },
            {"CalendarEventId": "bad id", "Unknown": "drop me"},
            {"CalendarEventId": 0, "Id": True},
            {"Id": "../bad"},
            {"CalendarEventId": 503, "Title": "No end", "OrgUnitName": "Third", "StartDateTime": None},
        ],
        next_url=f"{ORIGIN}{calendar_path}?page=2",
    )
    page2 = objects_page(
        [{"CalendarEventId": "A_2", "Title": "Second page", "OrgUnitName": "Course Two"}]
    )

    def calendar_route(request: Any) -> Any:
        if request.query == "":
            return json_reply(page1)
        if request.query == "page=2":
            return json_reply(page2)
        return text_reply("unexpected calendar page", status=500)

    routes = {("GET", calendar_path): calendar_route}
    install_routes(tc, routes)
    result = run_calendar_list(tc, str(course), json_output=True)
    expect_no_stderr(result, "RD-04 calendar json")
    expected = {
        "course_id": course,
        "events": [
            {
                "CalendarEventId": 500,
                "Id": "abc_DEF-1",
                "Title": "Lecture",
                "OrgUnitName": "Course One",
                "StartDateTime": "2025-03-04T05:06:07Z",
                "EndDateTime": "2025-03-04T06:00:00+00:00",
            },
            {
                "CalendarEventId": 501,
                "Title": "",
                "OrgUnitName": "",
                "StartDateTime": "",
                "EndDateTime": "2025-03-05T00:00:00Z",
            },
            {
                "CalendarEventId": 503,
                "Title": "No end",
                "OrgUnitName": "Third",
                "StartDateTime": "",
            },
            {
                "CalendarEventId": "A_2",
                "Title": "Second page",
                "OrgUnitName": "Course Two",
            },
        ],
    }
    assert_json_doc_equals(tc, result, expected, "RD-04 calendar json")
    assert_requests(
        result,
        [("GET", calendar_path), ("GET", calendar_path + "?page=2")],
        "RD-04 calendar json",
        cookies=cookies,
    )
    _assert_absent(
        result,
        ["NESTED_CAL_SECRET", "CAL_SECRET", "CAL_TITLE_SECRET", "Nested", "Secret"],
        "RD-04 calendar json",
    )
    assert_no_secrets_in_result(result, secrets, "RD-04 calendar json")

    install_routes(tc, routes)
    human = run_calendar_list(tc, str(course))
    expect_no_stderr(human, "RD-04 calendar human")
    assert_human_contains(
        human,
        [
            "Calendar – 2001",
            "Date",
            "Title",
            "Course",
            "2025-03-04T05:06",
            "Lecture",
            "Course One",
            "No end",
            "Third",
        ],
        "RD-04 calendar human",
    )
    _assert_absent(human, ["CAL_SECRET", "CAL_TITLE_SECRET"], "RD-04 calendar human")

    # Empty single-course human and JSON.
    install_routes(tc, {("GET", calendar_path): json_reply(objects_page([]))})
    empty_json = run_calendar_list(tc, str(course), json_output=True)
    expect_no_stderr(empty_json, "RD-04 calendar empty json")
    assert_json_doc_equals(
        tc, empty_json, {"course_id": course, "events": []}, "RD-04 calendar empty json"
    )
    assert_requests(empty_json, [("GET", calendar_path)], "RD-04 calendar empty json", cookies=cookies)

    install_routes(tc, {("GET", calendar_path): json_reply(objects_page([]))})
    empty_human = run_calendar_list(tc, str(course))
    expect_no_stderr(empty_human, "RD-04 calendar empty human")
    if empty_human.exit_code != 0 or empty_human.stdout != "No calendar events found for this course.\n":
        raise AssertionError(
            "RD-04 calendar empty human mismatch: "
            f"exit={empty_human.exit_code} stdout={empty_human.stdout!r}"
        )

    # All-course sorted JSON.
    all_routes: dict[tuple[str, str], Any] = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(2202, "Two"), enrollment(2201, "One")])
        ),
        ("GET", _api_path(2201, "calendar/events/")): json_reply(
            objects_page([{"CalendarEventId": 1, "Title": "Event one"}])
        ),
        ("GET", _api_path(2202, "calendar/events/")): json_reply(objects_page([])),
    }
    install_routes(tc, all_routes)
    all_json = run_calendar_list(tc, json_output=True)
    expect_no_stderr(all_json, "RD-04 calendar all json")
    assert_json_doc_equals(
        tc,
        all_json,
        [
            {"course_id": 2201, "events": [{"CalendarEventId": 1, "Title": "Event one"}]},
            {"course_id": 2202, "events": []},
        ],
        "RD-04 calendar all json",
    )
    assert_requests_unordered(
        all_json,
        [
            ("GET", ENROLLMENTS_PATH),
            ("GET", _api_path(2201, "calendar/events/")),
            ("GET", _api_path(2202, "calendar/events/")),
        ],
        "RD-04 calendar all json",
        cookies=cookies,
    )

    # Endpoint failure JSON document.
    failing_routes = {
        ("GET", calendar_path): text_reply(
            "password=CAL_FAIL_SECRET https://lighthouse.manipal.edu/private", status=500
        )
    }
    install_routes(tc, failing_routes)
    failed = run_calendar_list(tc, str(course), json_output=True)
    _assert_ref_failure(
        tc,
        failed,
        {"course_id": course, "events": []},
        "Remote server error (HTTP 500).",
        "RD-04 calendar failure json",
    )
    if "Warning: failed to fetch events: Remote server error (HTTP 500)." not in failed.stderr:
        raise AssertionError(f"RD-04 calendar failure json stderr mismatch: {failed.stderr[:400]!r}")
    _assert_absent(failed, ["CAL_FAIL_SECRET", "https://lighthouse.manipal.edu/private"], "RD-04 calendar failure json")
    assert_requests(failed, [("GET", calendar_path)], "RD-04 calendar failure json", cookies=cookies)

    # Session expiry retains its fixed category and makes no network request.
    tc.cookie_file.unlink()
    install_routes(tc, {("GET", calendar_path): json_reply(objects_page([]))})
    expired_json = run_calendar_list(tc, str(course), json_output=True)
    _assert_ref_failure(
        tc,
        expired_json,
        {"course_id": course, "events": []},
        "Session expired. Run: lighthouse auth login",
        "RD-04 calendar expired json",
    )
    assert_requests(expired_json, [], "RD-04 calendar expired json")
    if "Error: Session expired. Run: lh auth login" not in canonical_message(expired_json.stderr):
        raise AssertionError(f"RD-04 calendar expired json stderr mismatch: {expired_json.stderr[:300]!r}")

    expired_human = run_calendar_list(tc, str(course))
    _assert_human_failure(
        expired_human,
        "Error: Session expired. Run: lighthouse auth login",
        "RD-04 calendar expired human",
    )
    assert_requests(expired_human, [], "RD-04 calendar expired human")

    return {"scenarios": 7}


# ---------------------------------------------------------------------------
# RD-05 — quizzes list
# ---------------------------------------------------------------------------

@case("RD-05", "quiz list projection, pagination, human/JSON and failures", "RD-05")
def rd_05_quizzes(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 2001
    quizzes_path = _api_path(course, "quizzes/")
    page1 = objects_page(
        [
            {
                "QuizId": 700,
                "Name": "Quiz One",
                "StartDate": "2025-04-01T08:00:00Z",
                "EndDate": "2025-04-02T09:00:00Z",
                "IsActive": True,
                "Unknown": "QUIZ_SECRET_FIELD",
                "Description": "ignored",
            },
            {
                "QuizId": "701",
                "Name": "password=QUIZ_TITLE_SECRET",
                "StartDate": "bad\x1b",
                "EndDate": None,
                "IsActive": 1,
            },
            {"QuizId": True, "Name": "No id"},
            {"QuizId": 702, "IsActive": False},
            {"Unknown": "drop me"},
            {},
            None,
        ],
        next_url=f"{ORIGIN}{quizzes_path}?page=2",
    )
    page2 = objects_page(
        [
            {
                "QuizId": "703",
                "Name": "Second page",
                "StartDate": "2025-04-03T10:00:00Z",
                "EndDate": "2025-04-04T11:00:00Z",
                "IsActive": False,
            }
        ]
    )

    def quizzes_route(request: Any) -> Any:
        if request.query == "":
            return json_reply(page1)
        if request.query == "page=2":
            return json_reply(page2)
        return text_reply("unexpected quizzes page", status=500)

    routes = {("GET", quizzes_path): quizzes_route}
    install_routes(tc, routes)
    result = run_quiz_list(tc, str(course), json_output=True)
    expect_no_stderr(result, "RD-05 quizzes json")
    expected = {
        "course_id": course,
        "quizzes": [
            {
                "QuizId": 700,
                "Name": "Quiz One",
                "StartDate": "2025-04-01T08:00:00Z",
                "EndDate": "2025-04-02T09:00:00Z",
                "IsActive": True,
            },
            {"QuizId": 701, "Name": "", "StartDate": "", "EndDate": ""},
            {"Name": "No id"},
            {"QuizId": 702, "IsActive": False},
            {
                "QuizId": 703,
                "Name": "Second page",
                "StartDate": "2025-04-03T10:00:00Z",
                "EndDate": "2025-04-04T11:00:00Z",
                "IsActive": False,
            },
        ],
    }
    assert_json_doc_equals(tc, result, expected, "RD-05 quizzes json")
    assert_requests(
        result,
        [("GET", quizzes_path), ("GET", quizzes_path + "?page=2")],
        "RD-05 quizzes json",
        cookies=cookies,
    )
    _assert_absent(
        result,
        ["QUIZ_SECRET_FIELD", "QUIZ_TITLE_SECRET", "Description", "Unknown"],
        "RD-05 quizzes json",
    )
    assert_no_secrets_in_result(result, secrets, "RD-05 quizzes json")

    install_routes(tc, routes)
    human = run_quiz_list(tc, str(course))
    expect_no_stderr(human, "RD-05 quizzes human")
    assert_human_contains(
        human,
        [
            "Quizzes – 2001",
            "ID",
            "Name",
            "Start",
            "End",
            "700",
            "Quiz One",
            "2025-04-01T08:00",
            "2025-04-02T09:00",
            "703",
            "Second page",
        ],
        "RD-05 quizzes human",
    )
    _assert_absent(human, ["QUIZ_SECRET_FIELD", "QUIZ_TITLE_SECRET"], "RD-05 quizzes human")

    install_routes(tc, {("GET", quizzes_path): json_reply(objects_page([]))})
    empty_json = run_quiz_list(tc, str(course), json_output=True)
    expect_no_stderr(empty_json, "RD-05 quizzes empty json")
    assert_json_doc_equals(
        tc, empty_json, {"course_id": course, "quizzes": []}, "RD-05 quizzes empty json"
    )

    install_routes(tc, {("GET", quizzes_path): json_reply(objects_page([]))})
    empty_human = run_quiz_list(tc, str(course))
    expect_no_stderr(empty_human, "RD-05 quizzes empty human")
    if empty_human.exit_code != 0 or empty_human.stdout != "No quizzes found for this course.\n":
        raise AssertionError(
            "RD-05 quizzes empty human mismatch: "
            f"exit={empty_human.exit_code} stdout={empty_human.stdout!r}"
        )

    # All-course sorted JSON.
    all_routes: dict[tuple[str, str], Any] = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(2302, "Two"), enrollment(2301, "One")])
        ),
        ("GET", _api_path(2301, "quizzes/")): json_reply(
            objects_page([{"QuizId": 1, "Name": "Quiz one", "IsActive": True}])
        ),
        ("GET", _api_path(2302, "quizzes/")): json_reply(objects_page([])),
    }
    install_routes(tc, all_routes)
    all_json = run_quiz_list(tc, json_output=True)
    expect_no_stderr(all_json, "RD-05 quizzes all json")
    assert_json_doc_equals(
        tc,
        all_json,
        [
            {"course_id": 2301, "quizzes": [{"QuizId": 1, "Name": "Quiz one", "IsActive": True}]},
            {"course_id": 2302, "quizzes": []},
        ],
        "RD-05 quizzes all json",
    )
    assert_requests_unordered(
        all_json,
        [
            ("GET", ENROLLMENTS_PATH),
            ("GET", _api_path(2301, "quizzes/")),
            ("GET", _api_path(2302, "quizzes/")),
        ],
        "RD-05 quizzes all json",
        cookies=cookies,
    )

    failing_routes = {
        ("GET", quizzes_path): text_reply(
            "password=QUIZ_FAIL_SECRET https://lighthouse.manipal.edu/private", status=500
        )
    }
    install_routes(tc, failing_routes)
    failed = run_quiz_list(tc, str(course), json_output=True)
    _assert_ref_failure(
        tc,
        failed,
        {"course_id": course, "quizzes": []},
        "Remote server error (HTTP 500).",
        "RD-05 quizzes failure json",
    )
    if "Warning: failed to fetch quizzes: Remote server error (HTTP 500)." not in failed.stderr:
        raise AssertionError(f"RD-05 quizzes failure json stderr mismatch: {failed.stderr[:400]!r}")
    _assert_absent(failed, ["QUIZ_FAIL_SECRET", "https://lighthouse.manipal.edu/private"], "RD-05 quizzes failure json")

    install_routes(tc, failing_routes)
    failed_human = run_quiz_list(tc, str(course))
    _assert_human_failure(
        failed_human,
        "Warning: failed to fetch quizzes: Remote server error (HTTP 500).",
        "RD-05 quizzes failure human",
    )

    return {"scenarios": 7}


# ---------------------------------------------------------------------------
# RD-06 — quiz detail
# ---------------------------------------------------------------------------

@case("RD-06", "quiz detail projection, navigation rules, human/JSON and failures", "RD-06")
def rd_06_quiz_show(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 2001
    quiz_path = _api_path(course, "quizzes/55")
    quiz = {
        "QuizId": "55",
        "Name": "Midterm",
        "IsActive": "true",
        "Shuffle": "false",
        "PreventMovingBackwards": True,
        "IsSingleSession": 1,
        "AllowHints": "yes",
        "AutoExportToGrades": None,
        "StartDate": "2025-05-01T09:00:00Z",
        "EndDate": " 2025-05-02T10:00:00Z ",
        "DueDate": "bad\x1b",
        "AttemptsAllowed": {"IsUnlimited": False, "NumberOfAttemptsAllowed": "2"},
        "SubmissionTimeLimit": {"IsEnforced": "true", "TimeLimitValue": 30},
        "Description": {"Html": "<p>Read <b>carefully</b></p>", "Text": "fallback"},
        "Instructions": {"Html": {"nested": "ignored"}, "Text": "Use <i>pencil</i>"},
        "PagingTypeId": 4,
        "Secret": "QUIZ_SHOW_SECRET",  # pragma: allowlist secret
    }
    routes = {("GET", quiz_path): json_reply(quiz)}
    install_routes(tc, routes)
    result = run_quiz_show(tc, str(course), "55", json_output=True)
    expect_no_stderr(result, "RD-06 quiz show json")
    expected = {
        "course_id": course,
        "quiz": {
            "QuizId": 55,
            "Name": "Midterm",
            "IsActive": True,
            "Shuffle": False,
            "PreventMovingBackwards": True,
            "IsSingleSession": True,
            "AllowHints": True,
            "AutoExportToGrades": False,
            "StartDate": "2025-05-01T09:00:00Z",
            "EndDate": "2025-05-02T10:00:00Z",
            "DueDate": None,
            "AttemptsAllowed": {"IsUnlimited": False, "NumberOfAttemptsAllowed": "2"},
            "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 30},
            "Description": "Read carefully",
            "Instructions": "Use pencil",
            "PagingTypeId": 4,
            "Navigation": {
                "paging_type_id": 4,
                "layout": "Ten questions per page",
                "prevent_moving_backwards": True,
                "save_before_advancing": True,
                "can_revisit_previous_pages": False,
            },
        },
    }
    assert_json_doc_equals(tc, result, expected, "RD-06 quiz show json")
    assert_requests(result, [("GET", quiz_path)], "RD-06 quiz show json", cookies=cookies)
    _assert_absent(
        result,
        ["QUIZ_SHOW_SECRET", "fallback", "ignored", "Read <b>", "Use <i>"],
        "RD-06 quiz show json",
    )
    assert_no_secrets_in_result(result, secrets, "RD-06 quiz show json")

    install_routes(tc, routes)
    human = run_quiz_show(tc, str(course), "55")
    expect_no_stderr(human, "RD-06 quiz show human")
    assert_human_canonical_contains(
        human,
        [
            "📝 Midterm",
            "ID: 55",
            "Active: Yes",
            "Shuffle Questions: No",
            "Prevent Moving Back: Yes",
            "Single Session: Yes",
            "Allow Hints: Yes",
            "Auto-export to Grades: No",
            "Start: 2025-05-01T09:00",
            "End: 2025-05-02T10:00",
            "Due: —",
            "Attempts: 2",
            "Question Layout: Ten questions per page",
            "Save answers before advancing; previous pages cannot be revisited.",
            "Time Limit: 30 min",
            "Description: Read carefully",
            "Instructions: Use pencil",
            "Take it (starts a graded attempt): lighthouse student attempt start 2001 55",
            "Past attempts in browser: https://lighthouse.manipal.edu/d2l/lms/quizzing/user/quiz_submissions.d2l?ou=2001&qi=55",
        ],
        "RD-06 quiz show human",
    )
    _assert_absent(human, ["QUIZ_SHOW_SECRET"], "RD-06 quiz show human")

    # Malformed/default fields, unknown paging, non-dict rich text and missing keys.
    malformed_path = _api_path(course, "quizzes/56")
    malformed_quiz = {
        "QuizId": True,
        "Name": "password=QUIZ_NAME_SECRET",
        "IsActive": "maybe",
        "PreventMovingBackwards": "yes",
        "AttemptsAllowed": {"IsUnlimited": "no", "NumberOfAttemptsAllowed": True},
        "SubmissionTimeLimit": {"IsEnforced": 0, "TimeLimitValue": 2.5},
        "Instructions": None,
        "PagingTypeId": 9,
        "StartDate": "z" * 200,
    }
    install_routes(tc, {("GET", malformed_path): json_reply(malformed_quiz)})
    malformed_json = run_quiz_show(tc, str(course), "56", json_output=True)
    expect_no_stderr(malformed_json, "RD-06 quiz show malformed json")
    malformed_expected = {
        "course_id": course,
        "quiz": {
            "QuizId": None,
            "Name": "Quiz",
            "IsActive": False,
            "Shuffle": False,
            "PreventMovingBackwards": True,
            "IsSingleSession": False,
            "AllowHints": False,
            "AutoExportToGrades": False,
            "StartDate": None,
            "EndDate": None,
            "DueDate": None,
            "AttemptsAllowed": {"IsUnlimited": False},
            "SubmissionTimeLimit": {"IsEnforced": False, "TimeLimitValue": 2.5},
            "Instructions": "",
            "PagingTypeId": None,
            "Navigation": {
                "paging_type_id": None,
                "layout": "Unknown or classic paging",
                "prevent_moving_backwards": None,
                "save_before_advancing": True,
                "can_revisit_previous_pages": None,
            },
        },
    }
    assert_json_doc_equals(tc, malformed_json, malformed_expected, "RD-06 quiz show malformed json")
    _assert_absent(malformed_json, ["QUIZ_NAME_SECRET"], "RD-06 quiz show malformed json")

    install_routes(tc, {("GET", malformed_path): json_reply(malformed_quiz)})
    malformed_human = run_quiz_show(tc, str(course), "56")
    expect_no_stderr(malformed_human, "RD-06 quiz show malformed human")
    assert_human_canonical_contains(
        malformed_human,
        [
            "📝 Quiz",
            "ID: ?",
            "Prevent Moving Back: Yes",
            "Attempts: ?",
            "Question Layout: Unknown or classic paging",
            "Time Limit: None",
        ],
        "RD-06 quiz show malformed human",
    )
    _assert_absent(
        malformed_human,
        ["QUIZ_NAME_SECRET", "Save answers before advancing; previous pages"],
        "RD-06 quiz show malformed human",
    )

    # Name resolution fetches enrollments before the quiz detail request.
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course, "Algorithms", "ALG101")])
            ),
            ("GET", quiz_path): json_reply(
                {"QuizId": 55, "Name": "Resolved", "IsActive": True, "PagingTypeId": 0}
            ),
        },
    )
    resolved = run_quiz_show(tc, "Algo", "55", json_output=True)
    expect_no_stderr(resolved, "RD-06 quiz show resolved json")
    resolved_doc = parse_success(tc, resolved, "RD-06 quiz show resolved json")
    if resolved_doc.get("course_id") != course or resolved_doc["quiz"].get("Name") != "Resolved":
        raise AssertionError(f"RD-06 quiz show resolved json mismatch: {resolved_doc!r}")
    assert_requests(
        resolved,
        [("GET", ENROLLMENTS_PATH), ("GET", quiz_path)],
        "RD-06 quiz show resolved json",
        cookies=cookies,
    )

    # Non-dict detail response is a single safe error document.
    bad_shape_path = _api_path(course, "quizzes/57")
    install_routes(tc, {("GET", bad_shape_path): json_reply([1, 2, 3])})
    bad_shape = run_quiz_show(tc, str(course), "57", json_output=True)
    _assert_ref_failure(
        tc,
        bad_shape,
        {"course_id": course, "quiz": {}},
        "Quiz response has an invalid shape.",
        "RD-06 quiz show bad shape json",
    )
    assert_error_line(
        bad_shape,
        "Error: Quiz response has an invalid shape.",
        "RD-06 quiz show bad shape json",
    )
    assert_requests(bad_shape, [("GET", bad_shape_path)], "RD-06 quiz show bad shape json", cookies=cookies)

    install_routes(tc, {("GET", bad_shape_path): json_reply([1, 2, 3])})
    bad_shape_human = run_quiz_show(tc, str(course), "57")
    _assert_human_failure(
        bad_shape_human,
        "Error: Quiz response has an invalid shape.",
        "RD-06 quiz show bad shape human",
    )

    # HTTP 404 preserves the status category and does not echo identifiers.
    missing_path = _api_path(course, "quizzes/58")
    install_routes(
        tc,
        {
            ("GET", missing_path): text_reply(
                "password=QUIZ_404_SECRET https://lighthouse.manipal.edu/private", status=404  # gitleaks:allow
            )
        },
    )
    missing = run_quiz_show(tc, str(course), "58", json_output=True)
    _assert_ref_failure(
        tc,
        missing,
        {"course_id": course, "quiz": {}},
        "Not found (HTTP 404).",
        "RD-06 quiz show missing json",
    )
    assert_error_line(missing, "Error: Not found (HTTP 404).", "RD-06 quiz show missing json")
    _assert_absent(
        missing,
        ["QUIZ_404_SECRET", "https://lighthouse.manipal.edu/private"],
        "RD-06 quiz show missing json",
    )
    assert_requests(missing, [("GET", missing_path)], "RD-06 quiz show missing json", cookies=cookies)

    # Zero quiz ID fails validation before a request and is not echoed.
    zero_path = _api_path(course, "quizzes/0")
    install_routes(tc, {("GET", zero_path): json_reply({})})
    zero = run_quiz_show(tc, str(course), "0", json_output=True)
    _assert_ref_failure(
        tc,
        zero,
        {"course_id": course, "quiz": {}},
        "Command failed.",
        "RD-06 quiz show zero id json",
    )
    assert_error_line(zero, "Error: Command failed.", "RD-06 quiz show zero id json")
    assert_requests(zero, [], "RD-06 quiz show zero id json", cookies=cookies)

    # Invalid quiz id produces the JSON usage contract and never echoes input.
    bad_selector = "not-a-number-QUIZ_USE_SECRET"
    usage_json = run_raw(
        tc,
        ["quiz", str(course), bad_selector, "--json"],
        ["quiz", "show", str(course), bad_selector, "--json"],
    )
    parse_usage_failure(tc, usage_json, "RD-06 quiz show usage json")
    assert_error_line(
        usage_json,
        "Error: Invalid command arguments. See --help.",
        "RD-06 quiz show usage json",
    )
    _assert_absent(usage_json, [bad_selector, "QUIZ_USE_SECRET"], "RD-06 quiz show usage json")
    assert_requests(usage_json, [], "RD-06 quiz show usage json")

    usage_human = run_raw(
        tc,
        ["quiz", str(course), bad_selector],
        ["quiz", "show", str(course), bad_selector],
    )
    _assert_human_failure(
        usage_human,
        "Error: Invalid command arguments. See --help.",
        "RD-06 quiz show usage human",
        exit_code=2,
    )
    _assert_absent(usage_human, [bad_selector, "QUIZ_USE_SECRET"], "RD-06 quiz show usage human")

    help_result = run_raw(tc, ["quiz", "--help"], ["quiz", "show", "--help"])
    if help_result.exit_code != 0:
        raise AssertionError(f"RD-06 quiz show help exited {help_result.exit_code}")
    if "student attempt start" not in canonical_message(help_result.stdout):
        raise AssertionError("RD-06 quiz show help does not point to learner attempt commands")

    return {"scenarios": 11}


# ---------------------------------------------------------------------------
# RD-07 — single-course assignments
# ---------------------------------------------------------------------------

@case("RD-07", "assignment folders, detail fetch, dedupe, human/JSON and failures", "RD-07")
def rd_07_assignments_single(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 2001
    folders_path = _api_path(course, "dropbox/folders/")
    detail_302 = _api_path(course, "dropbox/folders/302")
    page1 = objects_page(
        [
            {
                "Id": 301,
                "Name": "<b>Essay</b> 1 &amp; more",
                "DueDate": "2025-05-10T23:59:00Z",
                "Attachments": [
                    {"Id": 9001, "FileName": "rubric.pdf", "Size": 2048, "Type": "File"},
                    {"Id": "9002", "FileName": "password=ATT_SECRET.pdf", "Size": 1, "Type": "Link"},
                    {"Id": 9003, "FileName": "ok.txt", "Size": -5, "Type": "password=TYPE_SECRET"},
                    {"Id": True, "FileName": "bad.txt", "Size": 1},
                    None,
                ],
                "CustomInstructions": {"Html": "<p>Read <b>this</b></p>", "Text": "ignored"},
                "SubmissionType": 0,
                "CategoryName": "ignored label",
                "Availability": {
                    "StartDate": "2025-05-01T00:00:00Z",
                    "EndDate": "2025-06-01T00:00:00Z",
                    "Secret": "x",
                },
                "Secret": "FOLDER_SECRET",  # pragma: allowlist secret
            },
            {
                "Id": "302",
                "Name": "Second",
                "Due": "2025-05-12T00:00:00Z",
            },
        ],
        next_url=f"{ORIGIN}{folders_path}?page=2",
    )
    page2 = objects_page(
        [
            {"Id": 303, "Name": "Page two", "Attachments": []},
            {"Id": 301, "Name": "Duplicate ignored without detail", "Attachments": []},
        ]
    )
    detail_302_payload = {
        "Id": 302,
        "Attachments": [
            {"Id": "9100", "FileName": "solution.zip", "Size": 4096, "Type": "Link"}
        ],
        "CustomInstructions": "<i>Detail instr</i>",
        "SubmissionType": 2,
        "CategoryName": "ignored detail label",
        "Availability": {"EndDate": "2025-05-20T00:00:00Z"},
    }

    def folders_route(request: Any) -> Any:
        if request.query == "":
            return json_reply(page1)
        if request.query == "page=2":
            return json_reply(page2)
        return text_reply("unexpected folders page", status=500)

    routes = {
        ("GET", folders_path): folders_route,
        ("GET", detail_302): json_reply(detail_302_payload),
    }
    install_routes(tc, routes)
    result = run_assignment_list(tc, str(course), json_output=True)
    expect_no_stderr(result, "RD-07 assignments json")
    expected = {
        "course_id": course,
        "assignments": [
            {
                "folder_id": 301,
                "name": "Essay 1 & more",
                "due_date": "2025-05-10T23:59:00Z",
                "attachment_count": 3,
                "attachments": [
                    {"file_id": 9001, "file_name": "rubric.pdf", "size": 2048, "attachment_type": "File"},
                    {"file_id": 9002, "file_name": "", "size": 1, "attachment_type": "Link"},
                    {"file_id": 9003, "file_name": "ok.txt", "size": 0, "attachment_type": "File"},
                ],
                "custom_instructions": "<p>Read <b>this</b></p>",
                "custom_instructions_preview": "Read this",
                "submission_type": "File submission",
                "availability": {
                    "start": "2025-05-01T00:00:00Z",
                    "end": "2025-06-01T00:00:00Z",
                },
            },
            {
                "folder_id": 302,
                "name": "Second",
                "due_date": "2025-05-12T00:00:00Z",
                "attachment_count": 1,
                "attachments": [
                    {"file_id": 9100, "file_name": "solution.zip", "size": 4096, "attachment_type": "Link"}
                ],
                "custom_instructions": "<i>Detail instr</i>",
                "custom_instructions_preview": "Detail instr",
                "submission_type": "On paper submission",
                "availability": {"start": None, "end": "2025-05-20T00:00:00Z"},
            },
            {
                "folder_id": 303,
                "name": "Page two",
                "due_date": "",
                "attachment_count": 0,
                "attachments": [],
                "custom_instructions": None,
                "custom_instructions_preview": None,
                "submission_type": "",
                "availability": None,
            },
        ],
    }
    assert_json_doc_equals(tc, result, expected, "RD-07 assignments json")
    assert_requests(
        result,
        [
            ("GET", folders_path),
            ("GET", folders_path + "?page=2"),
            ("GET", detail_302),
        ],
        "RD-07 assignments json",
        cookies=cookies,
    )
    _assert_absent(
        result,
        ["ATT_SECRET", "TYPE_SECRET", "FOLDER_SECRET", "ignored label", "Duplicate ignored"],
        "RD-07 assignments json",
    )
    assert_no_secrets_in_result(result, secrets, "RD-07 assignments json")

    install_routes(tc, routes)
    human = run_assignment_list(tc, str(course))
    expect_no_stderr(human, "RD-07 assignments human")
    assert_human_contains(
        human,
        [
            "📋 2001",
            "ID",
            "Name",
            "Due Date",
            "Attachments",
            "301",
            "Essay 1 & more",
            "2025-05-10T23:59",
            "Page two",
            "→ [301] Instructions: Read this",
            "→ [301] Opens: 2025-05-01T00:00",
            "→ [301] Closes: 2025-06-01T00:00",
        ],
        "RD-07 assignments human",
    )
    _assert_absent(
        human,
        ["ATT_SECRET", "TYPE_SECRET", "FOLDER_SECRET", "<b>Essay</b>", "<p>Read"],
        "RD-07 assignments human",
    )

    # Empty course: JSON and human empty paths.
    install_routes(tc, {("GET", folders_path): json_reply(objects_page([]))})
    empty_json = run_assignment_list(tc, str(course), json_output=True)
    expect_no_stderr(empty_json, "RD-07 assignments empty json")
    assert_json_doc_equals(
        tc, empty_json, {"course_id": course, "assignments": []}, "RD-07 assignments empty json"
    )
    assert_requests(empty_json, [("GET", folders_path)], "RD-07 assignments empty json", cookies=cookies)

    install_routes(tc, {("GET", folders_path): json_reply(objects_page([]))})
    empty_human = run_assignment_list(tc, str(course))
    expect_no_stderr(empty_human, "RD-07 assignments empty human")
    if (
        empty_human.exit_code != 0
        or empty_human.stdout != "\n📋 2001\n  No assignments found for this course.\n"
    ):
        raise AssertionError(
            "RD-07 assignments empty human mismatch: "
            f"exit={empty_human.exit_code} stdout={empty_human.stdout!r}"
        )

    # Mismatched detail identifier is rejected without echoing and skips the folder.
    folder_401 = _api_path(course, "dropbox/folders/401")
    mismatch_routes = {
        ("GET", folders_path): json_reply(
            objects_page([{"Id": 401, "Name": "Mismatch folder"}])
        ),
        ("GET", folder_401): json_reply(
            {"Id": 999, "Name": "password=DETAIL_SECRET", "Attachments": []}
        ),
    }
    install_routes(tc, mismatch_routes)
    mismatch = run_assignment_list(tc, str(course), json_output=True)
    if mismatch.exit_code != 0:
        raise AssertionError(f"RD-07 assignments mismatch json exited {mismatch.exit_code}")
    mismatch_doc = parse_success(tc, mismatch, "RD-07 assignments mismatch json")
    if mismatch_doc != {"course_id": course, "assignments": []}:
        raise AssertionError(f"RD-07 assignments mismatch json payload mismatch: {mismatch_doc!r}")
    if (
        "Warning: skipped malformed assignment folder: "
        "Assignment record has an invalid identifier." not in mismatch.stderr
    ):
        raise AssertionError(
            f"RD-07 assignments mismatch json stderr mismatch: {mismatch.stderr[:400]!r}"
        )
    _assert_absent(
        mismatch,
        ["401", "DETAIL_SECRET", "Mismatch folder"],
        "RD-07 assignments mismatch json",
    )
    assert_requests(
        mismatch,
        [("GET", folders_path), ("GET", folder_401)],
        "RD-07 assignments mismatch json",
        cookies=cookies,
    )

    # A valid duplicate after a malformed first detail record is still accepted.
    folder_402 = _api_path(course, "dropbox/folders/402")
    duplicate_routes = {
        ("GET", folders_path): json_reply(
            objects_page(
                [
                    {"Id": 402, "Name": "Broken first"},
                    {"Id": 402, "Name": "Recovered", "Attachments": []},
                ]
            )
        ),
        ("GET", folder_402): json_reply(
            {"Id": 402, "Attachments": "not-a-list"}
        ),
    }
    install_routes(tc, duplicate_routes)
    duplicate = run_assignment_list(tc, str(course), json_output=True)
    if duplicate.exit_code != 0:
        raise AssertionError(f"RD-07 assignments duplicate json exited {duplicate.exit_code}")
    duplicate_doc = parse_success(tc, duplicate, "RD-07 assignments duplicate json")
    if duplicate_doc != {
        "course_id": course,
        "assignments": [
            {
                "folder_id": 402,
                "name": "Recovered",
                "due_date": "",
                "attachment_count": 0,
                "attachments": [],
                "custom_instructions": None,
                "custom_instructions_preview": None,
                "submission_type": "",
                "availability": None,
            }
        ],
    }:
        raise AssertionError(f"RD-07 assignments duplicate json mismatch: {duplicate_doc!r}")
    if "Warning: skipped malformed assignment folder." not in duplicate.stderr:
        raise AssertionError(f"RD-07 assignments duplicate json stderr mismatch: {duplicate.stderr[:400]!r}")
    assert_requests(
        duplicate,
        [("GET", folders_path), ("GET", folder_402)],
        "RD-07 assignments duplicate json",
        cookies=cookies,
    )

    # Detail fetch failure is a non-success single JSON document.
    folder_403 = _api_path(course, "dropbox/folders/403")
    detail_failure_routes = {
        ("GET", folders_path): json_reply(
            objects_page([{"Id": 403, "Name": "Needs detail"}])
        ),
        ("GET", folder_403): text_reply(
            "password=DETAIL_FAIL_SECRET https://lighthouse.manipal.edu/private", status=500
        ),
    }
    install_routes(tc, detail_failure_routes)
    detail_failed = run_assignment_list(tc, str(course), json_output=True)
    _assert_ref_failure(
        tc,
        detail_failed,
        {"course_id": course, "assignments": []},
        "Remote server error (HTTP 500).",
        "RD-07 assignments detail failure json",
    )
    if "Warning: failed to fetch assignments: Remote server error (HTTP 500)." not in detail_failed.stderr:
        raise AssertionError(
            f"RD-07 assignments detail failure json stderr mismatch: {detail_failed.stderr[:400]!r}"
        )
    assert_requests(
        detail_failed,
        [("GET", folders_path), ("GET", folder_403)],
        "RD-07 assignments detail failure json",
        cookies=cookies,
    )
    _assert_absent(
        detail_failed,
        ["DETAIL_FAIL_SECRET", "https://lighthouse.manipal.edu/private"],
        "RD-07 assignments detail failure json",
    )

    install_routes(tc, detail_failure_routes)
    detail_failed_human = run_assignment_list(tc, str(course))
    _assert_human_failure(
        detail_failed_human,
        "Warning: failed to fetch assignments: Remote server error (HTTP 500).",
        "RD-07 assignments detail failure human",
    )

    # Session expiry preserves its fixed category before any request.
    tc.cookie_file.unlink()
    install_routes(tc, {("GET", folders_path): json_reply(objects_page([]))})
    expired = run_assignment_list(tc, str(course), json_output=True)
    _assert_ref_failure(
        tc,
        expired,
        {"course_id": course, "assignments": []},
        "Session expired. Run: lighthouse auth login",
        "RD-07 assignments expired json",
    )
    assert_error_line(
        expired,
        "Error: Session expired. Run: lighthouse auth login",
        "RD-07 assignments expired json",
    )
    assert_requests(expired, [], "RD-07 assignments expired json")

    return {"scenarios": 8}


# ---------------------------------------------------------------------------
# RD-08 — assignment projection hardening
# ---------------------------------------------------------------------------

@case("RD-08", "assignment HTML strip, rich-text bounds, attachments and submission labels", "RD-08")
def rd_08_assignments_hardening(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 2001
    folders_path = _api_path(course, "dropbox/folders/")
    deep_html: dict[str, Any] = {"Leaf": "deep"}
    for _ in range(70):
        deep_html = {"Html": deep_html}
    folders = objects_page(
        [
            {
                "Id": 601,
                "Name": "<b>Hello</b> &amp; <i>world</i>",
                "DueDate": "password=DUE_SECRET",
                "CustomInstructions": {"Html": deep_html, "Text": "Fallback instructions"},
                "Attachments": [
                    {"Id": 610, "FileName": "link.url", "Size": 0, "Type": "Link"},
                    {"Id": 611, "FileName": "password=FILE_SECRET.txt", "Size": 5, "Type": "File"},
                    {"Id": 612, "FileName": "bad\x1b.txt", "Size": 5, "Type": "File"},
                    {"Id": 613, "FileName": "ok.txt", "Size": "not-int", "Type": None},
                    {"Id": 0, "FileName": "skip.txt", "Size": 1, "Type": "File"},
                    {"Id": 614, "FileName": "strsize.txt", "Size": "12", "Type": 5},
                    "broken",
                ],
                "SubmissionType": "0000000001",
                "CategoryName": "ignored category",
                "Availability": {"StartDate": "bad\x1b", "EndDate": {"nested": "x"}},
            },
            {
                "Id": 602,
                "Name": "x&#10;control",
                "DueDate": "2025-06-01T00:00:00Z",
                "CustomInstructions": "token=INSTR_SECRET",
                "Attachments": [],
                "SubmissionType": 99,
                "CategoryName": "Manual review",
            },
            {
                "Id": 603,
                "Name": "Detail Folder",
                "SubmissionType": 4,
                "CategoryName": "List Category",
                "Availability": {"StartDate": "2025-07-01T00:00:00Z"},
            },
            {
                "Id": 604,
                "Name": "A &lt; B",
                "CustomInstructions": "y" * 5000,
                "Attachments": [],
                "SubmissionType": True,
                "CategoryName": "token=CAT_SECRET",
            },
            {
                "Id": 606,
                "Name": "Fallback Category",
                "CategoryName": "List Category",
            },
        ]
    )
    detail_603 = {
        "Id": 603,
        "Attachments": [],
        "CategoryName": "Detail Category",
        "CustomInstructions": {"Text": "Detail instructions"},
    }
    detail_606 = {
        "Id": 606,
        "Attachments": [],
        "CategoryName": "Detail Category",
    }
    routes = {
        ("GET", folders_path): json_reply(folders),
        ("GET", _api_path(course, "dropbox/folders/603")): json_reply(detail_603),
        ("GET", _api_path(course, "dropbox/folders/606")): json_reply(detail_606),
    }
    install_routes(tc, routes)
    result = run_assignment_list(tc, str(course), json_output=True)
    expect_no_stderr(result, "RD-08 assignments hardening json")
    expected = {
        "course_id": course,
        "assignments": [
            {
                "folder_id": 601,
                "name": "Hello & world",
                "due_date": "",
                "attachment_count": 5,
                "attachments": [
                    {"file_id": 610, "file_name": "link.url", "size": 0, "attachment_type": "Link"},
                    {"file_id": 611, "file_name": "", "size": 5, "attachment_type": "File"},
                    {"file_id": 612, "file_name": "", "size": 5, "attachment_type": "File"},
                    {"file_id": 613, "file_name": "ok.txt", "size": 0, "attachment_type": "File"},
                    {"file_id": 614, "file_name": "strsize.txt", "size": 0, "attachment_type": "File"},
                ],
                "custom_instructions": "Fallback instructions",
                "custom_instructions_preview": "Fallback instructions",
                "submission_type": "Text submission",
                "availability": None,
            },
            {
                "folder_id": 602,
                "name": "",
                "due_date": "2025-06-01T00:00:00Z",
                "attachment_count": 0,
                "attachments": [],
                "custom_instructions": None,
                "custom_instructions_preview": None,
                "submission_type": "Manual review",
                "availability": None,
            },
            {
                "folder_id": 603,
                "name": "Detail Folder",
                "due_date": "",
                "attachment_count": 0,
                "attachments": [],
                "custom_instructions": "Detail instructions",
                "custom_instructions_preview": "Detail instructions",
                "submission_type": "File or text submission",
                "availability": {"start": "2025-07-01T00:00:00Z", "end": None},
            },
            {
                "folder_id": 604,
                "name": "A _ B",
                "due_date": "",
                "attachment_count": 0,
                "attachments": [],
                "custom_instructions": None,
                "custom_instructions_preview": None,
                "submission_type": "",
                "availability": None,
            },
            {
                "folder_id": 606,
                "name": "Fallback Category",
                "due_date": "",
                "attachment_count": 0,
                "attachments": [],
                "custom_instructions": None,
                "custom_instructions_preview": None,
                "submission_type": "Detail Category",
                "availability": None,
            },
        ],
    }
    assert_json_doc_equals(tc, result, expected, "RD-08 assignments hardening json")
    assert_requests(
        result,
        [
            ("GET", folders_path),
            ("GET", _api_path(course, "dropbox/folders/603")),
            ("GET", _api_path(course, "dropbox/folders/606")),
        ],
        "RD-08 assignments hardening json",
        cookies=cookies,
    )
    _assert_absent(
        result,
        [
            "DUE_SECRET",
            "FILE_SECRET",
            "INSTR_SECRET",
            "CAT_SECRET",
            "List Category",
            "ignored category",
            "bad\x1b",
            "deep",
        ],
        "RD-08 assignments hardening json",
    )
    assert_no_secrets_in_result(result, secrets, "RD-08 assignments hardening json")

    install_routes(tc, routes)
    human = run_assignment_list(tc, str(course))
    expect_no_stderr(human, "RD-08 assignments hardening human")
    assert_human_contains(
        human,
        [
            "📋 2001",
            "Hello & world",
            "A _ B",
            "→ [601] Instructions: Fallback instructions",
            "→ [603] Instructions: Detail instructions",
            "→ [603] Opens: 2025-07-01T00:00",
        ],
        "RD-08 assignments hardening human",
    )
    _assert_absent(
        human,
        ["DUE_SECRET", "FILE_SECRET", "INSTR_SECRET", "CAT_SECRET", "bad\x1b"],
        "RD-08 assignments hardening human",
    )

    return {"scenarios": 2}


def _assignment_entry(
    folder_id: int,
    name: str,
    *,
    due_date: str = "",
    attachments: list[dict[str, Any]] | None = None,
    custom_instructions: str | None = None,
    custom_instructions_preview: str | None = None,
    submission_type: str = "",
    availability: dict[str, Any] | None = None,
) -> dict[str, Any]:
    selected = attachments or []
    return {
        "folder_id": folder_id,
        "name": name,
        "due_date": due_date,
        "attachment_count": len(selected),
        "attachments": selected,
        "custom_instructions": custom_instructions,
        "custom_instructions_preview": custom_instructions_preview,
        "submission_type": submission_type,
        "availability": availability,
    }


# ---------------------------------------------------------------------------
# RD-09 — all-course assignments
# ---------------------------------------------------------------------------

@case("RD-09", "all-course assignments fanout, grouped human, empty quiet and blank selector", "RD-09")
def rd_09_assignments_all(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    enrollments = enrollment_page(
        [
            enrollment(8003, "Three", "C3"),
            enrollment(8002, "password=COURSE_SECRET", "C2"),
            enrollment(8001, "One", "C1"),
        ]
    )
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollments),
        ("GET", _api_path(8001, "dropbox/folders/")): json_reply(
            objects_page([{"Id": 501, "Name": "Assignment One", "Attachments": []}])
        ),
        ("GET", _api_path(8002, "dropbox/folders/")): json_reply(
            objects_page([{"Id": 502, "Name": "Assignment Two", "Attachments": []}])
        ),
        ("GET", _api_path(8003, "dropbox/folders/")): json_reply(objects_page([])),
    }
    install_routes(tc, routes)
    result = run_assignment_list(tc, json_output=True)
    expect_no_stderr(result, "RD-09 assignments all json")
    expected = [
        {"course_id": 8001, "assignments": [_assignment_entry(501, "Assignment One")]},
        {"course_id": 8002, "assignments": [_assignment_entry(502, "Assignment Two")]},
        {"course_id": 8003, "assignments": []},
    ]
    assert_json_doc_equals(tc, result, expected, "RD-09 assignments all json")
    assert_requests_unordered(
        result,
        [
            ("GET", ENROLLMENTS_PATH),
            ("GET", _api_path(8001, "dropbox/folders/")),
            ("GET", _api_path(8002, "dropbox/folders/")),
            ("GET", _api_path(8003, "dropbox/folders/")),
        ],
        "RD-09 assignments all json",
        cookies=cookies,
    )
    _assert_absent(result, ["COURSE_SECRET"], "RD-09 assignments all json")
    assert_no_secrets_in_result(result, secrets, "RD-09 assignments all json")

    install_routes(tc, routes)
    human = run_assignment_list(tc)
    expect_no_stderr(human, "RD-09 assignments all human")
    assert_human_contains(
        human,
        [
            "📋 One",
            "Assignment One",
            "📋 Course-8002",
            "Assignment Two",
        ],
        "RD-09 assignments all human",
    )
    _assert_absent(
        human,
        ["COURSE_SECRET", "📋 Three", "📋 8003"],
        "RD-09 assignments all human",
    )

    # All-course failure retains per-course error and exits 1.
    failure_routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(8102, "Broken", "B"), enrollment(8101, "Healthy", "H")])
        ),
        ("GET", _api_path(8101, "dropbox/folders/")): json_reply(
            objects_page([{"Id": 511, "Name": "Healthy Assignment", "Attachments": []}])
        ),
        ("GET", _api_path(8102, "dropbox/folders/")): text_reply(
            "password=FOLDER_FAIL_SECRET https://lighthouse.manipal.edu/private", status=500
        ),
    }
    install_routes(tc, failure_routes)
    failed_json = run_assignment_list(tc, json_output=True)
    failed_expected = [
        {"course_id": 8101, "assignments": [_assignment_entry(511, "Healthy Assignment")]},
        {
            "course_id": 8102,
            "assignments": [],
            "error": "Remote server error (HTTP 500).",
        },
    ]
    _assert_json_doc_with_exit(
        tc,
        failed_json,
        failed_expected,
        "RD-09 assignments all failure json",
        exit_code=1,
    )
    if "Warning: failed to fetch assignments: Remote server error (HTTP 500)." not in failed_json.stderr:
        raise AssertionError(
            f"RD-09 assignments all failure json stderr mismatch: {failed_json.stderr[:400]!r}"
        )
    _assert_absent(
        failed_json,
        ["FOLDER_FAIL_SECRET", "https://lighthouse.manipal.edu/private"],
        "RD-09 assignments all failure json",
    )
    assert_requests_unordered(
        failed_json,
        [
            ("GET", ENROLLMENTS_PATH),
            ("GET", _api_path(8101, "dropbox/folders/")),
            ("GET", _api_path(8102, "dropbox/folders/")),
        ],
        "RD-09 assignments all failure json",
        cookies=cookies,
    )

    install_routes(tc, failure_routes)
    failed_human = run_assignment_list(tc)
    if failed_human.exit_code != 1:
        raise AssertionError(f"RD-09 assignments all failure human exited {failed_human.exit_code}")
    if "Warning: failed to fetch assignments: Remote server error (HTTP 500)." not in failed_human.stderr:
        raise AssertionError(
            f"RD-09 assignments all failure human stderr mismatch: {failed_human.stderr[:400]!r}"
        )
    assert_human_contains(
        failed_human,
        ["📋 Healthy", "Healthy Assignment"],
        "RD-09 assignments all failure human",
        exit_code=1,
    )

    # Empty all-course human output is quiet.
    quiet_routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([enrollment(8201, "Quiet", "Q")])),
        ("GET", _api_path(8201, "dropbox/folders/")): json_reply(objects_page([])),
    }
    install_routes(tc, quiet_routes)
    quiet_human = run_assignment_list(tc)
    expect_no_stderr(quiet_human, "RD-09 assignments all quiet human")
    if quiet_human.exit_code != 0:
        raise AssertionError(f"RD-09 assignments all quiet human exited {quiet_human.exit_code}")
    expect_stdout_empty(quiet_human, "RD-09 assignments all quiet human")

    # A blank COURSE argument is not an all-course request and performs no lookup.
    blank_selector = "   "
    install_routes(tc, quiet_routes)
    blank_json = run_assignment_list(tc, blank_selector, json_output=True)
    _assert_ref_failure(
        tc,
        blank_json,
        {"course_id": None, "assignments": []},
        "Command failed. Run: lighthouse courses",
        "RD-09 assignments blank selector json",
    )
    assert_requests(blank_json, [], "RD-09 assignments blank selector json", cookies=cookies)
    if "Warning: course None failed: Command failed. Run: lh course list" not in canonical_message(blank_json.stderr):
        raise AssertionError(f"RD-09 assignments blank selector json stderr mismatch: {blank_json.stderr[:400]!r}")

    install_routes(tc, quiet_routes)
    blank_human = run_assignment_list(tc, blank_selector)
    _assert_human_failure(
        blank_human,
        "Error: Command failed. Run: lighthouse courses",
        "RD-09 assignments blank selector human",
    )
    assert_requests(blank_human, [], "RD-09 assignments blank selector human", cookies=cookies)

    return {"scenarios": 6}


# ---------------------------------------------------------------------------
# RD-10 — shared all-course fanout safety across every collection
# ---------------------------------------------------------------------------

@case("RD-10", "shared all-course fanout safety across all read collections", "RD-10")
def rd_10_shared_fanout_safety(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)

    def empty_collection_routes(command: str, course: int) -> dict[tuple[str, str], Any]:
        if command == "grades":
            return _grade_routes(course, schema=[])
        if command == "announcements":
            return {("GET", _api_path(course, "news/")): json_reply(objects_page([]))}
        if command == "calendar":
            return {("GET", _api_path(course, "calendar/events/")): json_reply(objects_page([]))}
        if command == "quizzes":
            return {("GET", _api_path(course, "quizzes/")): json_reply(objects_page([]))}
        if command == "assignments":
            return {("GET", _api_path(course, "dropbox/folders/")): json_reply(objects_page([]))}
        raise AssertionError(f"unknown command {command}")

    def empty_request_paths(command: str, course: int) -> list[tuple[str, str]]:
        if command == "grades":
            return [
                ("GET", _api_path(course, "grades/")),
                ("GET", _api_path(course, "grades/values/myGradeValues/")),
            ]
        if command == "announcements":
            return [("GET", _api_path(course, "news/"))]
        if command == "calendar":
            return [("GET", _api_path(course, "calendar/events/"))]
        if command == "quizzes":
            return [("GET", _api_path(course, "quizzes/"))]
        if command == "assignments":
            return [("GET", _api_path(course, "dropbox/folders/"))]
        raise AssertionError(f"unknown command {command}")

    def failure_path(command: str, course: int) -> str:
        if command == "grades":
            return _api_path(course, "grades/")
        if command == "announcements":
            return _api_path(course, "news/")
        if command == "calendar":
            return _api_path(course, "calendar/events/")
        if command == "quizzes":
            return _api_path(course, "quizzes/")
        if command == "assignments":
            return _api_path(course, "dropbox/folders/")
        raise AssertionError(f"unknown command {command}")

    commands = [
        ("grades", "grades", run_grade_list),
        ("announcements", "announcements", run_announcement_list),
        ("calendar", "events", run_calendar_list),
        ("quizzes", "quizzes", run_quiz_list),
        ("assignments", "assignments", run_assignment_list),
    ]

    # Empty two-course fanout: quiet human output and deterministically sorted JSON.
    for command, collection_key, runner in commands:
        routes: dict[tuple[str, str], Any] = {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(11002, "Two"), enrollment(11001, "One")])
            )
        }
        for course in (11001, 11002):
            routes.update(empty_collection_routes(command, course))
        install_routes(tc, routes)
        json_result = runner(tc, json_output=True)
        expect_no_stderr(json_result, f"RD-10 {command} empty json")
        assert_json_doc_equals(
            tc,
            json_result,
            [
                {"course_id": 11001, collection_key: []},
                {"course_id": 11002, collection_key: []},
            ],
            f"RD-10 {command} empty json",
        )
        expected_requests: list[tuple[str, str]] = [("GET", ENROLLMENTS_PATH)]
        for course in (11001, 11002):
            expected_requests.extend(empty_request_paths(command, course))
        assert_requests_unordered(
            json_result,
            expected_requests,
            f"RD-10 {command} empty json",
            cookies=cookies,
        )

        install_routes(tc, routes)
        human_result = runner(tc)
        expect_no_stderr(human_result, f"RD-10 {command} empty human")
        if human_result.exit_code != 0:
            raise AssertionError(f"RD-10 {command} empty human exited {human_result.exit_code}")
        expect_stdout_empty(human_result, f"RD-10 {command} empty human")

        # Roster budget is rejected before any per-course request.
        over_budget = enrollment_page(
            [enrollment(12000 + index, f"Course {index}", f"C{index}") for index in range(1, 102)]
        )
        budget_routes = {("GET", ENROLLMENTS_PATH): json_reply(over_budget)}
        install_routes(tc, budget_routes)
        budget = runner(tc, json_output=True)
        budget_message = (
            "All-course reads are limited to 100 courses; found 101. "
            "Specify COURSE_ID to narrow the request."
        )
        _assert_json_doc_with_exit(
            tc,
            budget,
            [{"course_id": None, collection_key: [], "error": budget_message}],
            f"RD-10 {command} budget json",
            exit_code=1,
        )
        assert_error_line(budget, f"Error: {budget_message}", f"RD-10 {command} budget json")
        assert_requests(budget, [("GET", ENROLLMENTS_PATH)], f"RD-10 {command} budget json", cookies=cookies)

        # Single-course endpoint failure is one sanitized JSON document.
        fail_course = 13001
        fail_path = failure_path(command, fail_course)
        fail_routes = {
            ("GET", fail_path): text_reply(
                f"password=FAIL_SECRET_{command} https://lighthouse.manipal.edu/private",
                status=500,
            )
        }
        install_routes(tc, fail_routes)
        failed = runner(tc, str(fail_course), json_output=True)
        _assert_ref_failure(
            tc,
            failed,
            {"course_id": fail_course, collection_key: []},
            "Remote server error (HTTP 500).",
            f"RD-10 {command} failure json",
        )
        if f"Warning: failed to fetch {collection_key}: Remote server error (HTTP 500)." not in failed.stderr:
            raise AssertionError(
                f"RD-10 {command} failure json stderr mismatch: {failed.stderr[:400]!r}"
            )
        _assert_absent(
            failed,
            [f"FAIL_SECRET_{command}", "https://lighthouse.manipal.edu/private"],
            f"RD-10 {command} failure json",
        )
        assert_requests(failed, [("GET", fail_path)], f"RD-10 {command} failure json", cookies=cookies)
        assert_no_secrets_in_result(failed, secrets, f"RD-10 {command} failure json")

    # Invalid paginated payload is normalized into a secret-safe error.
    normalized_course = 14001
    normalized_path = _api_path(normalized_course, "news/")
    install_routes(
        tc,
        {
            ("GET", normalized_path): json_reply(
                {"Objects": "password=BAD_ITEMS_SECRET", "Next": "https://lighthouse.manipal.edu/private"}
            )
        },
    )
    normalized = run_announcement_list(tc, str(normalized_course), json_output=True)
    _assert_ref_failure(
        tc,
        normalized,
        {"course_id": normalized_course, "announcements": []},
        "Network error. Check your connection and try again.",
        "RD-10 normalized worker failure",
    )
    _assert_absent(
        normalized,
        ["BAD_ITEMS_SECRET", "https://lighthouse.manipal.edu/private"],
        "RD-10 normalized worker failure",
    )

    # Genuine permission denial is preserved in JSON and human output.
    permission_course = 15001
    permission_path = _api_path(permission_course, "calendar/events/")
    permission_routes = {
        ("GET", permission_path): text_reply(
            "password=PERMISSION_SECRET https://lighthouse.manipal.edu/private", status=403
        ),
        ("GET", WHOAMI_PATH): json_reply({"Identifier": "synthetic-user"}),
    }
    install_routes(tc, permission_routes)
    permission_json = run_calendar_list(tc, str(permission_course), json_output=True)
    _assert_ref_failure(
        tc,
        permission_json,
        {"course_id": permission_course, "events": []},
        "Permission denied (HTTP 403).",
        "RD-10 permission json",
    )
    if "Warning: failed to fetch events: Permission denied (HTTP 403)." not in permission_json.stderr:
        raise AssertionError(
            f"RD-10 permission json stderr mismatch: {permission_json.stderr[:400]!r}"
        )
    _assert_absent(
        permission_json,
        ["PERMISSION_SECRET", "https://lighthouse.manipal.edu/private"],
        "RD-10 permission json",
    )
    assert_requests(
        permission_json,
        [("GET", permission_path), ("GET", WHOAMI_PATH)],
        "RD-10 permission json",
        cookies=cookies,
    )

    install_routes(tc, permission_routes)
    permission_human = run_calendar_list(tc, str(permission_course))
    _assert_human_failure(
        permission_human,
        "Warning: failed to fetch events: Permission denied (HTTP 403).",
        "RD-10 permission human",
    )
    assert_requests(
        permission_human,
        [("GET", permission_path), ("GET", WHOAMI_PATH)],
        "RD-10 permission human",
        cookies=cookies,
    )

    # A 35-course roster is supported through the worker pool.
    roster_ids = [16001 + index for index in range(35)]
    roster_routes: dict[tuple[str, str], Any] = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page(
                [enrollment(course, f"Roster {course}", f"R{course}") for course in reversed(roster_ids)]
            )
        )
    }
    expected_roster_requests: list[tuple[str, str]] = [("GET", ENROLLMENTS_PATH)]
    for course in roster_ids:
        path = _api_path(course, "quizzes/")
        roster_routes[("GET", path)] = json_reply(objects_page([]))
        expected_roster_requests.append(("GET", path))
    install_routes(tc, roster_routes)
    roster = run_quiz_list(tc, json_output=True)
    expect_no_stderr(roster, "RD-10 35-course roster json")
    assert_json_doc_equals(
        tc,
        roster,
        [{"course_id": course, "quizzes": []} for course in roster_ids],
        "RD-10 35-course roster json",
    )
    if roster.exit_code != 0:
        raise AssertionError("RD-10 35-course roster json did not exit 0")
    assert_requests_unordered(
        roster,
        expected_roster_requests,
        "RD-10 35-course roster json",
        cookies=cookies,
    )

    return {"scenarios": 5 * 3 + 4}
