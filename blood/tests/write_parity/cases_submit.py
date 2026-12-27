"""Strict differential cases for guarded assignment submission.

Every case runs against the real Python reference CLI and the native Blood
fixture CLI.  Synthetic HTTPS listeners bind loopback only; assertions check
canonical request origins, exact request sequences, cookies, multipart bytes,
safe diagnostics and the native D-06 envelope/error-code contract.
"""
from __future__ import annotations

import datetime as _datetime
import html
import json
import os
import re
import time
from pathlib import Path
from typing import Any

from auth_parity.harness import Reply, synthetic_cookies
from read_parity.support import (
    API_LE,
    COOKIE_NAMES,
    DEFAULT_PASSPHRASE,
    ENROLLMENTS_PATH,
    ORIGIN,
    assert_no_secrets_in_config,
    assert_no_secrets_in_result,
    enrollment,
    enrollment_page,
    expect_exit,
    expect_no_stderr,
    install_routes,
    json_reply,
    objects_page,
    seed_cookies,
    stderr_error_line,
    synthetic_secret_map,
)
from write_parity.support import (
    Case,
    DRY_RUN_WARNING,
    DropConnection,
    NEEDS_OPT_IN_MESSAGE,
    NEEDS_YES_MESSAGE,
    TtyAction,
    USAGE_MESSAGE,
    assert_dry_run_requests,
    assert_failure_json,
    assert_human_failure,
    assert_no_markers,
    assert_requests,
    canonical_message,
    case_registry,
    dropbox_detail_path,
    dropbox_list_path,
    expect_exit as _unused_expect_exit,
    file_state,
    json_reply as _unused_json_reply,
    make_file,
    mute_fixture_errors,
    parse_failure,
    parse_json_document,
    parse_multipart,
    parse_success,
    request_targets,
    run_scripted_tty,
    run_submit,
    standard_routes,
    submit_argv,
    submit_endpoint,
    text_reply,
    tree_state,
)

CASES, case = case_registry()

SESSION_EXPIRED = "Session expired. Run: lh auth login"
FILE_NOT_FOUND = "File not found."
COULD_NOT_READ = "Could not read file."
COMMAND_FAILED = "Command failed."
NETWORK_ERROR = "Network error. Check your connection and try again."
OUTCOME_UNKNOWN = (
    "Submission outcome is unknown because the API returned an unsupported result shape. "
    "Verify the assignment status before trying again."
)
COURSE_NOT_FOUND = "Course not found. Run: lh course list"
AMBIGUOUS_COURSE = "Ambiguous course match. Use a numeric OrgUnitId for an exact match."
FOLDER_NOT_FOUND = "Dropbox folder not found. Run: lh assignment list"
AMBIGUOUS_FOLDER = "Ambiguous folder match. Use the numeric FolderId for an exact match."
INVALID_FOLDER = "Folder identifier is invalid. Use a positive numeric FolderId or a folder name."
PERMISSION_SUBMIT = "Permission denied. Check your enrollment and submission rights."
RATE_LIMITED_SUBMIT = "Rate limited. No retry was attempted."
UNEXPECTED_REDIRECT = "The server returned an unexpected redirect."
TEXT_REFUSAL = (
    "This assignment takes a text submission, not a file. Nothing was submitted; "
    "enter the text on Brightspace."
)
PAPER_REFUSAL = "This assignment is submitted on paper, not online. Nothing was submitted."
OBSERVE_REFUSAL = (
    "This assignment is assessed by observation, not by file upload. Nothing was submitted."
)
SUBMITTED_AT = "2026-05-10T14:30:00Z"


def _json(status: int, data: Any) -> Any:
    return json_reply(data, status=status)


def _raise_collected(title: str, failures: list[str]) -> None:
    if failures:
        raise AssertionError(title + ": " + " | ".join(failures))


def _check(failures: list[str], label: str, fn: Any) -> None:
    try:
        fn()
    except AssertionError as exc:
        failures.append(f"{label}: {exc}")


def _expected_dry_run(
    *,
    course_id: int = 8001,
    course_name: str = "Signals & Systems",
    folder_id: int = 801,
    folder_name: str = "Assignment 1",
    folder_verified: bool = True,
    file_name: str = "answer.txt",
    size: int = 10,
) -> dict[str, Any]:
    return {
        "dry_run": True,
        "course_id": course_id,
        "course_name": course_name,
        "folder_id": folder_id,
        "folder_name": folder_name,
        "folder_verified": folder_verified,
        "file": {"name": file_name, "size_bytes": size},
    }


def _expected_success(
    *,
    course_id: int = 8001,
    course_name: str = "Signals & Systems",
    folder_id: int = 801,
    folder_name: str = "Assignment 1",
    file_name: str = "solution.txt",
    size: int = 10,
    submission_id: Any = 9001,
    submitted_at: str = SUBMITTED_AT,
) -> dict[str, Any]:
    return {
        "submission_id": submission_id,
        "folder_id": folder_id,
        "folder_name": folder_name,
        "course_id": course_id,
        "course_name": course_name,
        "file": {"name": file_name, "size_bytes": size},
        "submitted_at": submitted_at,
    }


def _assert_upload_requests(
    result: Any,
    cookies: dict[str, str],
    label: str,
    *,
    course_id: int = 8001,
    folder_id: int = 801,
) -> None:
    assert_requests(
        result,
        [
            ("GET", ENROLLMENTS_PATH),
            ("GET", dropbox_list_path(course_id)),
            ("GET", dropbox_detail_path(course_id, folder_id)),
            ("POST", submit_endpoint(course_id, folder_id)),
        ],
        label,
        cookies=cookies,
    )


def _post_request(result: Any, label: str) -> Any:
    posts = [request for request in result.requests if request.method == "POST"]
    if len(posts) != 1:
        raise AssertionError(f"{label}: expected exactly one POST, saw {len(posts)}")
    return posts[0]


def _assert_multipart_file(
    request: Any,
    *,
    filename: str,
    file_bytes: bytes,
    label: str,
    mime: str = "text/plain",
) -> None:
    parsed = parse_multipart(request, label)
    description = f"Submitted via lighthouse-cli: {filename}"
    escaped_text = html.escape(description)
    expected_rich = {"Text": description, "Html": f"<p>{escaped_text}</p>"}
    if parsed["rich"] != expected_rich:
        raise AssertionError(f"{label}: rich text mismatch: {parsed['rich']!r}")
    expected_raw = json.dumps(expected_rich)
    if parsed["rich_raw"] != expected_raw:
        raise AssertionError(
            f"{label}: rich text JSON formatting mismatch: {parsed['rich_raw']!r} != {expected_raw!r}"
        )
    if parsed["mime"] != mime:
        raise AssertionError(f"{label}: multipart MIME mismatch: {parsed['mime']!r} != {mime!r}")
    expected_header = filename.replace('"', '\\"')
    if parsed["filename_header"] != expected_header:
        raise AssertionError(
            f"{label}: multipart filename mismatch: {parsed['filename_header']!r} != {expected_header!r}"
        )
    if parsed["file_bytes"] != file_bytes:
        raise AssertionError(f"{label}: multipart file bytes mismatch")


# ---------------------------------------------------------------------------
# SUB-01 — course and folder resolution, detail fallback, pagination
# ---------------------------------------------------------------------------

@case(
    "SUB-01-course-and-folder-resolution",
    "course numeric/name resolution, catalog projection, ambiguity and missing course errors",
    "SUB-01",
)
def sub_01_course_and_folder_resolution(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    answer = make_file(tc, "answer.txt", b"DRY_RUN_BODY")
    enrollment_items = [
        enrollment(8001, "Signals & Systems", "SS101"),
        enrollment(8002, "Statistical Signals Lab", "SS102"),
        enrollment(7000, "Signals Admin", "ADM", type_code="Department"),
        {
            "OrgUnit": {
                "Id": True,
                "Name": "Signals Bool",
                "Type": {"Code": "Course Offering"},
            }
        },
        {
            "OrgUnit": {
                "Id": 8001,
                "Name": "Signals Duplicate",
                "Type": {"Code": "Course Offering"},
            }
        },
    ]
    routes = standard_routes()
    routes[("GET", ENROLLMENTS_PATH)] = json_reply(enrollment_page(enrollment_items))
    failures: list[str] = []

    def _run_dry(course: str, folder: str, *, path: Path = answer, expected_course: str = "Signals & Systems", expected_cid: int = 8001) -> None:
        install_routes(tc, routes)
        result = run_submit(
            tc, course, folder, path, json_output=True, dry_run=True
        )
        expect_no_stderr(result, f"resolution {course}/{folder}")
        data = parse_success(tc, result, f"resolution {course}/{folder}")
        expected = _expected_dry_run(
            course_id=expected_cid,
            course_name=expected_course,
            size=len(path.read_bytes()),
        )
        if data != expected:
            raise AssertionError(f"resolution data mismatch: {data!r} != {expected!r}")
        assert_dry_run_requests(result, cookies, f"resolution {course}/{folder}")
        assert_no_secrets_in_result(result, secrets, f"resolution {course}/{folder}")

    _check(
        failures,
        "name-resolution",
        lambda: _run_dry(" signals & ", " assignment 1 "),
    )
    _check(
        failures,
        "numeric-leading-zeros",
        lambda: _run_dry("08001", "0801"),
    )

    def _numeric_fallback_name() -> None:
        fallback_routes = standard_routes(
            enrollment_reply=json_reply(
                enrollment_page([enrollment(8002, "Another Course", "AC1")])
            )
        )
        install_routes(tc, fallback_routes)
        result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
        expect_no_stderr(result, "numeric fallback")
        expected = _expected_dry_run(course_name="Course-8001", size=len(answer.read_bytes()))
        data = parse_success(tc, result, "numeric fallback")
        if data != expected:
            raise AssertionError(f"numeric fallback mismatch: {data!r} != {expected!r}")
        assert_dry_run_requests(result, cookies, "numeric fallback")

    _check(failures, "numeric-fallback-name", _numeric_fallback_name)

    def _course_error(course: str, message: str, code: str, expected_requests: int) -> None:
        install_routes(tc, routes)
        result = run_submit(tc, course, "801", answer, json_output=True, dry_run=True)
        assert_failure_json(tc, result, f"course {course!r}", message, expected_code=code)
        expected = [("GET", ENROLLMENTS_PATH)] * expected_requests
        assert_requests(result, expected, f"course {course!r}", cookies=cookies)
        assert_no_markers(result, ["Signals & Systems", "Signals Duplicate"], f"course {course!r}")

    _check(
        failures,
        "ambiguous-course",
        lambda: _course_error("signals", AMBIGUOUS_COURSE, "validation", 1),
    )
    _check(
        failures,
        "missing-course",
        lambda: _course_error("nonexistent", COURSE_NOT_FOUND, "validation", 1),
    )
    _check(
        failures,
        "empty-course-no-network",
        lambda: _course_error("   ", COURSE_NOT_FOUND, "validation", 0),
    )

    def _catalog_failure() -> None:
        broken = standard_routes(
            enrollment_reply=_json(500, {"Message": "error"})
        )
        install_routes(tc, broken)
        result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
        assert_failure_json(
            tc,
            result,
            "catalog failure",
            "Remote server error (HTTP 500).",
            expected_code="network",
        )
        assert_requests(
            result,
            [("GET", ENROLLMENTS_PATH)],
            "catalog failure",
            cookies=cookies,
        )

    _check(failures, "catalog-failure", _catalog_failure)
    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-01 course resolution failed", failures)
    return {"checks": 7}


@case(
    "SUB-01-folder-selectors-and-ids",
    "folder selector validation, case-insensitive names, strict positive IDs and ambiguity",
    "SUB-01",
)
def sub_01_folder_selectors(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    answer = make_file(tc, "answer.txt", b"FOLDER_BODY")
    folders = [
        {"Id": 801, "Name": "Assignment 1", "SubmissionType": 0},
        {"Id": "802", "Name": "Lab Report 1", "SubmissionType": 0},
        {"Id": True, "Name": "Bool Folder", "SubmissionType": 0},
        {"Id": 0, "Name": "Zero Folder", "SubmissionType": 0},
        {"Id": 1.5, "Name": "Float Folder", "SubmissionType": 0},
        {"Id": "bad", "Name": "Bad Id Folder", "SubmissionType": 0},
        {"Name": "No Id Folder", "SubmissionType": 0},
    ]
    routes = standard_routes()
    routes[("GET", dropbox_list_path(8001))] = json_reply(objects_page(folders))
    routes[("GET", dropbox_detail_path(8001, 801))] = json_reply(
        {"Id": 801, "Name": "Assignment 1", "SubmissionType": 0}
    )
    routes[("GET", dropbox_detail_path(8001, 802))] = json_reply(
        {"Id": 802, "Name": "Lab Report 1", "SubmissionType": 0}
    )
    failures: list[str] = []

    for selector in ("0", "-1", "+801", "1.5", ".", "..", "/", "\\", "   "):
        def _invalid(selector: str = selector) -> None:
            install_routes(tc, routes)
            if selector == "-1":
                if tc.is_native:
                    argv = [
                        "assignment",
                        "submit",
                        "8001",
                        "--file",
                        str(answer),
                        "--json",
                        "--dry-run",
                        "--",
                        selector,
                    ]
                else:
                    argv = [
                        "submit",
                        "8001",
                        "--file",
                        str(answer),
                        "--json",
                        "--dry-run",
                        "--",
                        selector,
                    ]
                result = tc.run(argv)
            else:
                result = run_submit(tc, "8001", selector, answer, json_output=True, dry_run=True)
            assert_failure_json(
                tc, result, f"invalid folder {selector!r}", INVALID_FOLDER, expected_code="validation"
            )
            assert_requests(
                result, [("GET", ENROLLMENTS_PATH)], f"invalid folder {selector!r}", cookies=cookies
            )

        _check(failures, f"invalid-{selector!r}", _invalid)

    def _numeric_missing() -> None:
        install_routes(tc, routes)
        result = run_submit(tc, "8001", "999", answer, json_output=True, dry_run=True)
        assert_failure_json(tc, result, "missing folder", FOLDER_NOT_FOUND, expected_code="not_found")
        assert_requests(
            result,
            [("GET", ENROLLMENTS_PATH), ("GET", dropbox_list_path(8001))],
            "missing folder",
            cookies=cookies,
        )

    _check(failures, "numeric-missing", _numeric_missing)

    def _bool_id_not_positive() -> None:
        install_routes(tc, routes)
        result = run_submit(tc, "8001", "1", answer, json_output=True, dry_run=True)
        assert_failure_json(
            tc, result, "bool folder id", FOLDER_NOT_FOUND, expected_code="not_found"
        )
        assert_requests(
            result,
            [("GET", ENROLLMENTS_PATH), ("GET", dropbox_list_path(8001))],
            "bool folder id",
            cookies=cookies,
        )

    _check(failures, "bool-id-numeric", _bool_id_not_positive)

    def _name_success(selector: str, folder_id: int, folder_name: str) -> None:
        install_routes(tc, routes)
        result = run_submit(tc, "8001", selector, answer, json_output=True, dry_run=True)
        expect_no_stderr(result, f"folder name {selector!r}")
        data = parse_success(tc, result, f"folder name {selector!r}")
        expected = _expected_dry_run(
            folder_id=folder_id,
            folder_name=folder_name,
            size=len(answer.read_bytes()),
        )
        if data != expected:
            raise AssertionError(f"folder name data mismatch: {data!r} != {expected!r}")
        assert_requests(
            result,
            [
                ("GET", ENROLLMENTS_PATH),
                ("GET", dropbox_list_path(8001)),
                ("GET", dropbox_detail_path(8001, folder_id)),
            ],
            f"folder name {selector!r}",
            cookies=cookies,
        )

    _check(failures, "name-case-insensitive", lambda: _name_success(" LAB REPORT ", 802, "Lab Report 1"))
    _check(failures, "leading-zero-numeric", lambda: _name_success("0801", 801, "Assignment 1"))

    for selector, label in (("bad id", "bad-id"), ("no id", "no-id"), ("zero", "zero-id"), ("float", "float-id"), ("bool", "bool-name")):
        def _malformed_name(selector: str = selector) -> None:
            install_routes(tc, routes)
            result = run_submit(tc, "8001", selector, answer, json_output=True, dry_run=True)
            assert_failure_json(
                tc,
                result,
                f"malformed folder {selector!r}",
                INVALID_FOLDER,
                expected_code="validation",
            )
            assert_requests(
                result,
                [("GET", ENROLLMENTS_PATH), ("GET", dropbox_list_path(8001))],
                f"malformed folder {selector!r}",
                cookies=cookies,
            )

        _check(failures, label, _malformed_name)

    def _ambiguous_folder() -> None:
        install_routes(tc, routes)
        result = run_submit(tc, "8001", "folder", answer, json_output=True, dry_run=True)
        assert_failure_json(
            tc, result, "ambiguous folder", AMBIGUOUS_FOLDER, expected_code="validation"
        )
        assert_requests(
            result,
            [("GET", ENROLLMENTS_PATH), ("GET", dropbox_list_path(8001))],
            "ambiguous folder",
            cookies=cookies,
        )

    def _missing_name() -> None:
        install_routes(tc, routes)
        result = run_submit(tc, "8001", "no-such-folder", answer, json_output=True, dry_run=True)
        assert_failure_json(
            tc, result, "missing folder name", FOLDER_NOT_FOUND, expected_code="not_found"
        )
        assert_requests(
            result,
            [("GET", ENROLLMENTS_PATH), ("GET", dropbox_list_path(8001))],
            "missing folder name",
            cookies=cookies,
        )

    _check(failures, "ambiguous-folder", _ambiguous_folder)
    _check(failures, "missing-folder-name", _missing_name)
    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-01 folder selectors failed", failures)
    return {"checks": 20}


@case(
    "SUB-01-detail-fallback-and-unverified-plan",
    "unreadable or unsafe folder detail falls back with warning; literal Unknown folder is verified",
    "SUB-01",
    "SUB-03",
)
def sub_01_detail_fallback(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    body = b"DRY_RUN_DETAIL"
    answer = make_file(tc, "answer.txt", body)
    failures: list[str] = []

    for label, detail_reply in (
        ("404", _json(404, {"Message": "missing"})),
        ("non-object", _json(200, [1, 2])),
        ("blank-name", _json(200, {"Id": 801, "Name": "   ", "SubmissionType": 0})),
        (
            "unsafe-name",
            _json(200, {"Id": 801, "Name": "token=abcdef", "SubmissionType": 0}),
        ),
    ):
        def _check_fallback(label: str = label, detail_reply: Any = detail_reply) -> None:
            routes = standard_routes(detail_reply=detail_reply)
            install_routes(tc, routes)
            expected = _expected_dry_run(
                folder_name="Unknown folder",
                folder_verified=False,
                size=len(body),
            )
            expected["warning"] = DRY_RUN_WARNING
            result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
            expect_no_stderr(result, f"detail {label}")
            data = parse_success(tc, result, f"detail {label}")
            if data != expected:
                raise AssertionError(f"detail {label} data mismatch: {data!r} != {expected!r}")
            assert_dry_run_requests(result, cookies, f"detail {label}")
            assert_no_secrets_in_result(result, secrets, f"detail {label}")

        _check(failures, f"json-{label}", _check_fallback)

    def _human_warning() -> None:
        routes = standard_routes(detail_reply=_json(500, {"Message": "error"}))
        install_routes(tc, routes)
        result = run_submit(tc, "8001", "801", answer, dry_run=True)
        expect_exit(result, 0, "detail human warning")
        expect_no_stderr(result, "detail human warning")
        expected = (
            "Would submit to 'Unknown folder' in 'Signals & Systems'.\n"
            f"  File: answer.txt ({len(body)} bytes)\n"
            f"Warning: {DRY_RUN_WARNING}\n"
        )
        if result.stdout != expected:
            raise AssertionError(f"detail human output mismatch: {result.stdout!r} != {expected!r}")
        assert_dry_run_requests(result, cookies, "detail human warning")

    _check(failures, "human-warning", _human_warning)

    def _literal_unknown_folder() -> None:
        routes = standard_routes(
            detail_reply=_json(200, {"Id": 801, "Name": "Unknown folder", "SubmissionType": 0}
            )
        )
        install_routes(tc, routes)
        result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
        expect_no_stderr(result, "literal Unknown folder")
        expected = _expected_dry_run(
            folder_name="Unknown folder",
            folder_verified=True,
            size=len(body),
        )
        data = parse_success(tc, result, "literal Unknown folder")
        if data != expected:
            raise AssertionError(f"literal Unknown folder mismatch: {data!r} != {expected!r}")
        assert_dry_run_requests(result, cookies, "literal Unknown folder")

    _check(failures, "literal-unknown-folder", _literal_unknown_folder)
    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-01 detail fallback failed", failures)
    return {"checks": 6}


@case(
    "SUB-02-submission-type-gate",
    "text/paper/observation folders refused before prompt, file read, dry run and POST",
    "SUB-02",
)
def sub_02_submission_type_gate(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    body = b"TYPE_GATE_BODY"
    answer = make_file(tc, "answer.txt", body, mode=0o000)
    failures: list[str] = []

    refusal_types = (
        (1, TEXT_REFUSAL),
        (2, PAPER_REFUSAL),
        (3, OBSERVE_REFUSAL),
        ("0000000001", TEXT_REFUSAL),
        ("3", OBSERVE_REFUSAL),
    )
    for value, message in refusal_types:
        def _refused(value: Any = value, message: str = message) -> None:
            routes = standard_routes(
                submission_type=value,
                detail_reply=_json(200, {"Id": 801, "Name": "Assignment 1", "SubmissionType": value}
                ),
            )
            install_routes(tc, routes)
            result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
            assert_failure_json(
                tc, result, f"type {value!r}", message, expected_code="refused"
            )
            assert_dry_run_requests(result, cookies, f"type {value!r}")
            if any(request.method == "POST" for request in result.requests):
                raise AssertionError(f"type {value!r}: refusal POSTed")

        _check(failures, f"refused-{value!r}", _refused)

    for value in (0, 4, 99, True, 1.5, "not-a-number", None):
        def _allowed(value: Any = value) -> None:
            routes = standard_routes(
                detail_reply=_json(200, {"Id": 801, "Name": "Assignment 1", "SubmissionType": value}
                )
            )
            install_routes(tc, routes)
            result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
            expect_no_stderr(result, f"allowed type {value!r}")
            data = parse_success(tc, result, f"allowed type {value!r}")
            expected = _expected_dry_run(size=len(body))
            if data != expected:
                raise AssertionError(f"allowed type {value!r} data mismatch: {data!r}")
            assert_dry_run_requests(result, cookies, f"allowed type {value!r}")
            if any(request.method == "POST" for request in result.requests):
                raise AssertionError(f"allowed type {value!r}: dry-run POSTed")

        _check(failures, f"allowed-{value!r}", _allowed)

    def _human_refusal() -> None:
        routes = standard_routes(
            detail_reply=_json(200, {"Id": 801, "Name": "Assignment 1", "SubmissionType": 2}
            )
        )
        install_routes(tc, routes)
        result = run_submit(tc, "8001", "801", answer, dry_run=True)
        assert_human_failure(result, "human type refusal", PAPER_REFUSAL)
        assert_dry_run_requests(result, cookies, "human type refusal")

    _check(failures, "human-refusal", _human_refusal)

    def _refused_before_interactive_prompt() -> None:
        routes = standard_routes(
            detail_reply=_json(200, {"Id": 801, "Name": "Assignment 1", "SubmissionType": 1}
            )
        )
        install_routes(tc, routes)
        argv = submit_argv(
            tc,
            "8001",
            "801",
            answer,
            json_output=True,
            native_opt_in=True,
        )
        result = run_scripted_tty(tc, argv, timeout=5.0)
        assert_failure_json(tc, result, "TTY type refusal", TEXT_REFUSAL, expected_code="refused")
        assert_dry_run_requests(result, cookies, "TTY type refusal")
        if "Confirm [y/N]" in result.stdout or "Confirm [y/N]" in result.stderr:
            raise AssertionError("TTY type refusal prompted before refusing")
        if "Submit to" in result.stdout or "Submit to" in result.stderr:
            raise AssertionError("TTY type refusal showed a confirmation banner")

    _check(failures, "refused-before-prompt", _refused_before_interactive_prompt)
    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-02 submission type gate failed", failures)
    return {"checks": len(refusal_types) + 8}


# ---------------------------------------------------------------------------
# SUB-03 — dry-run
# ---------------------------------------------------------------------------

@case(
    "SUB-03-dry-run-plan-human-json",
    "dry-run JSON/human plans, size-only reading, no --yes needed, yes precedence, no state writes",
    "SUB-03",
)
def sub_03_dry_run(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    body = b"DRY_RUN_PAYLOAD_123"
    answer = make_file(tc, "answer.txt", body)
    homework = make_file(tc, tc.home / "homework.bin", b"HOME_FILE")
    config_before = tree_state(tc.config)
    file_before = file_state(answer)
    failures: list[str] = []

    def _json_plan(label: str, *, yes: bool = False, path: Path | str = answer, name: str = "answer.txt", size: int = len(body)) -> None:
        install_routes(tc, standard_routes())
        result = run_submit(
            tc, "8001", "801", path, json_output=True, dry_run=True, yes=yes
        )
        expect_no_stderr(result, label)
        expected = _expected_dry_run(file_name=name, size=size)
        data = parse_success(tc, result, label)
        if data != expected:
            raise AssertionError(f"{label} mismatch: {data!r} != {expected!r}")
        assert_dry_run_requests(result, cookies, label)
        assert_no_secrets_in_result(result, secrets, label)

    _check(failures, "json-plan", lambda: _json_plan("json dry-run"))
    _check(failures, "dry-run-wins-over-yes", lambda: _json_plan("dry-run with yes", yes=True))
    _check(
        failures,
        "relative-path",
        lambda: _json_plan("relative path", path="answer.txt"),
    )
    _check(
        failures,
        "home-expansion",
        lambda: _json_plan("home path", path="~/homework.bin", name="homework.bin", size=len(b"HOME_FILE")),
    )

    def _human_plan() -> None:
        install_routes(tc, standard_routes())
        result = run_submit(tc, "8001", "801", answer, dry_run=True)
        expect_exit(result, 0, "human dry-run")
        expect_no_stderr(result, "human dry-run")
        expected = (
            "Would submit to 'Assignment 1' in 'Signals & Systems'.\n"
            f"  File: answer.txt ({len(body)} bytes)\n"
        )
        if result.stdout != expected:
            raise AssertionError(f"human dry-run mismatch: {result.stdout!r} != {expected!r}")
        assert_dry_run_requests(result, cookies, "human dry-run")

    _check(failures, "human-plan", _human_plan)
    if file_state(answer) != file_before:
        failures.append("dry-run modified the local file")
    if tree_state(tc.config) != config_before:
        failures.append("dry-run modified config/session files")
    _raise_collected("SUB-03 dry-run failed", failures)
    return {"checks": 5}


# ---------------------------------------------------------------------------
# SUB-04 / SUB-07 — confirmation guards and opt-in
# ---------------------------------------------------------------------------

@case(
    "SUB-04-noninteractive-refusal-and-opt-in",
    "non-TTY refusal before network, missing --yes first, native opt-in cannot be bypassed",
    "SUB-04",
    "SUB-07",
)
def sub_04_noninteractive_and_opt_in(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    body = b"GUARD_BODY_SECRET"
    answer = make_file(tc, "answer.txt", body)
    config_before = tree_state(tc.config)
    file_before = file_state(answer)
    failures: list[str] = []

    def _json_yes_refusal() -> None:
        install_routes(tc, standard_routes())
        result = run_submit(tc, "8001", "801", answer, json_output=True)
        assert_failure_json(
            tc, result, "non-TTY JSON", NEEDS_YES_MESSAGE, expected_code="refused"
        )
        if result.requests:
            raise AssertionError("non-TTY refusal contacted the fixture")
        assert_no_markers(result, ["GUARD_BODY_SECRET", str(answer)], "non-TTY JSON")
        assert_no_secrets_in_result(result, secrets, "non-TTY JSON")

    def _human_yes_refusal() -> None:
        install_routes(tc, standard_routes())
        result = run_submit(tc, "8001", "801", answer)
        assert_human_failure(result, "non-TTY human", NEEDS_YES_MESSAGE)
        if result.requests:
            raise AssertionError("non-TTY human refusal contacted the fixture")
        assert_no_markers(result, ["GUARD_BODY_SECRET", str(answer)], "non-TTY human")

    _check(failures, "json-needs-yes", _json_yes_refusal)
    _check(failures, "human-needs-yes", _human_yes_refusal)

    if tc.is_native:
        def _missing_opt_in() -> None:
            install_routes(tc, standard_routes())
            result = run_submit(
                tc, "8001", "801", answer, json_output=True, yes=True, native_opt_in=False
            )
            assert_failure_json(
                tc, result, "missing opt-in", NEEDS_OPT_IN_MESSAGE, expected_code="refused"
            )
            if result.requests:
                raise AssertionError("missing opt-in contacted the fixture")
            assert_no_markers(result, ["GUARD_BODY_SECRET", str(answer)], "missing opt-in")
            assert_no_secrets_in_result(result, secrets, "missing opt-in")

        def _env_cannot_bypass_opt_in() -> None:
            install_routes(tc, standard_routes())
            result = run_submit(
                tc,
                "8001",
                "801",
                answer,
                json_output=True,
                yes=True,
                native_opt_in=False,
                extra_env={
                    "LH_ALLOW_REAL_SUBMISSION": "1",
                    "LIGHTHOUSE_ALLOW_REAL_SUBMISSION": "1",
                    "LH_ALLOW_REAL_SUBMISSIONS": "1",
                },
            )
            assert_failure_json(
                tc,
                result,
                "env opt-in bypass",
                NEEDS_OPT_IN_MESSAGE,
                expected_code="refused",
            )
            if result.requests:
                raise AssertionError("env opt-in bypass contacted the fixture")

        def _yes_order_reported_first() -> None:
            install_routes(tc, standard_routes())
            result = run_submit(
                tc,
                "8001",
                "801",
                answer,
                json_output=True,
                yes=False,
                native_opt_in=True,
            )
            assert_failure_json(
                tc, result, "missing yes with opt-in", NEEDS_YES_MESSAGE, expected_code="refused"
            )
            if result.requests:
                raise AssertionError("missing yes with opt-in contacted the fixture")

        _check(failures, "native-missing-opt-in", _missing_opt_in)
        _check(failures, "native-env-bypass", _env_cannot_bypass_opt_in)
        _check(failures, "native-yes-order", _yes_order_reported_first)
    else:
        def _reference_rejects_opt_in_flag() -> None:
            argv = [
                "submit",
                "8001",
                "801",
                "--file",
                str(answer),
                "--yes",
                "--json",
                "--allow-real-submission",
            ]
            install_routes(tc, standard_routes())
            result = tc.run(argv)
            assert_failure_json(tc, result, "reference unknown opt-in flag", USAGE_MESSAGE)
            if result.requests:
                raise AssertionError("unknown opt-in flag contacted the fixture")
            assert_no_markers(result, ["GUARD_BODY_SECRET"], "reference unknown opt-in flag")

        _check(failures, "reference-rejects-native-flag", _reference_rejects_opt_in_flag)

    if file_state(answer) != file_before:
        failures.append("guard changed the local file")
    if tree_state(tc.config) != config_before:
        failures.append("guard changed config/session state")
    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-04/SUB-07 guard failed", failures)
    return {"checks": 5}


@case(
    "SUB-04-interactive-confirm-and-decline",
    "interactive confirmation, trimmed y/yes, JSON stderr prompts, decline/EOF cancellation without POST",
    "SUB-04",
)
def sub_04_interactive_confirm(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    body = b"INTERACTIVE_BODY"
    answer = make_file(tc, "answer.txt", body)
    config_before = tree_state(tc.config)
    file_before = file_state(answer)
    failures: list[str] = []

    def _json_accept() -> None:
        install_routes(tc, standard_routes())
        argv = submit_argv(
            tc, "8001", "801", answer, json_output=True, native_opt_in=True
        )
        result = run_scripted_tty(
            tc,
            argv,
            actions=[TtyAction("Confirm [y/N]: ", "y\n", stream="stderr")],
        )
        expect_exit(result, 0, "interactive JSON yes")
        data = parse_success(tc, result, "interactive JSON yes")
        expected = _expected_success(file_name="answer.txt", size=len(body))
        if data != expected:
            raise AssertionError(f"interactive JSON yes data mismatch: {data!r} != {expected!r}")
        for fragment in (
            "Submit to 'Assignment 1' in 'Signals & Systems'?",
            "  File: answer.txt",
            "Confirm [y/N]: ",
        ):
            if fragment not in result.stderr:
                raise AssertionError(f"interactive JSON prompt missing {fragment!r}: {result.stderr[:400]!r}")
        if "Submission cancelled." in result.stderr:
            raise AssertionError("interactive JSON yes reported cancellation")
        for leaked in ("Confirm [y/N]", "Submit to", "Submission cancelled"):
            if leaked in result.stdout:
                raise AssertionError(f"interactive JSON prompt leaked to stdout: {leaked!r}")
        _assert_upload_requests(result, cookies, "interactive JSON yes")
        _assert_multipart_file(
            _post_request(result, "interactive JSON yes"),
            filename="answer.txt",
            file_bytes=body,
            label="interactive JSON yes",
        )
        assert_no_secrets_in_result(result, secrets, "interactive JSON yes")

    def _human_accept() -> None:
        install_routes(tc, standard_routes())
        argv = submit_argv(tc, "8001", "801", answer, native_opt_in=True)
        result = run_scripted_tty(
            tc,
            argv,
            actions=[TtyAction("Confirm [y/N]: ", " YES \n", stream="stdout")],
        )
        expect_exit(result, 0, "interactive human yes")
        expect_no_stderr(result, "interactive human yes")
        for fragment in (
            "Submit to 'Assignment 1' in 'Signals & Systems'?",
            "  File: answer.txt",
            "Confirm [y/N]: ",
            "Submitted successfully!",
            "  Submission ID: 9001",
            "  Folder: Assignment 1",
            "  Course: Signals & Systems",
            "  File: answer.txt",
            f"  Submitted at: {SUBMITTED_AT}",
        ):
            if fragment not in result.stdout:
                raise AssertionError(
                    f"interactive human output missing {fragment!r}: {result.stdout[:500]!r}"
                )
        _assert_upload_requests(result, cookies, "interactive human yes")
        _assert_multipart_file(
            _post_request(result, "interactive human yes"),
            filename="answer.txt",
            file_bytes=body,
            label="interactive human yes",
        )

    _check(failures, "json-accept", _json_accept)
    _check(failures, "human-accept", _human_accept)

    for label, payload in (
        ("n", "n\n"),
        ("empty", "\n"),
        ("invalid", "yeah\n"),
        ("eof", b"\x04"),
    ):
        def _json_decline(label: str = label, payload: Any = payload) -> None:
            install_routes(tc, standard_routes())
            argv = submit_argv(
                tc, "8001", "801", answer, json_output=True, native_opt_in=True
            )
            result = run_scripted_tty(
                tc,
                argv,
                actions=[TtyAction("Confirm [y/N]: ", payload, stream="stderr")],
            )
            expect_exit(result, 0, f"interactive JSON decline {label}")
            data = parse_success(tc, result, f"interactive JSON decline {label}")
            if data != {"cancelled": True}:
                raise AssertionError(f"decline {label} data mismatch: {data!r}")
            for fragment in (
                "Submit to 'Assignment 1' in 'Signals & Systems'?",
                "  File: answer.txt",
                "Confirm [y/N]: ",
                "Submission cancelled.",
            ):
                if fragment not in result.stderr:
                    raise AssertionError(f"decline {label} stderr missing {fragment!r}")
            for leaked in ("Confirm [y/N]", "Submit to", "Submission cancelled"):
                if leaked in result.stdout:
                    raise AssertionError(f"decline {label} prompt leaked to stdout")
            assert_dry_run_requests(result, cookies, f"decline {label}")
            if any(request.method == "POST" for request in result.requests):
                raise AssertionError(f"decline {label} unexpectedly POSTed")
            if file_state(answer) != file_before:
                raise AssertionError(f"decline {label} changed the local file")

        _check(failures, f"decline-{label}", _json_decline)

    def _human_decline() -> None:
        install_routes(tc, standard_routes())
        argv = submit_argv(tc, "8001", "801", answer, native_opt_in=True)
        result = run_scripted_tty(
            tc,
            argv,
            actions=[TtyAction("Confirm [y/N]: ", "\n", stream="stdout")],
        )
        expect_exit(result, 0, "interactive human decline")
        expect_no_stderr(result, "interactive human decline")
        for fragment in (
            "Submit to 'Assignment 1' in 'Signals & Systems'?",
            "Confirm [y/N]: ",
            "Submission cancelled.",
        ):
            if fragment not in result.stdout:
                raise AssertionError(f"human decline missing {fragment!r}")
        assert_dry_run_requests(result, cookies, "human decline")

    _check(failures, "human-decline", _human_decline)
    if file_state(answer) != file_before:
        failures.append("interactive cases changed the local file")
    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-04 interactive confirmation failed", failures)
    return {"checks": 7}


# ---------------------------------------------------------------------------
# SUB-05 / SUB-06 — real upload, multipart bytes, metadata projection
# ---------------------------------------------------------------------------

_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|\+00:00)$"
)


def _wall_clock_check(
    stamp: str,
    not_before: _datetime.datetime,
    not_after: _datetime.datetime,
    label: str,
) -> None:
    if not _TIMESTAMP_RE.fullmatch(stamp):
        raise AssertionError(f"{label}: unsafe/missing timestamp was not projected to RFC3339: {stamp!r}")
    normalized = re.sub(r"(\.\d{6})\d+", r"\1", stamp).replace("Z", "+00:00")
    parsed = _datetime.datetime.fromisoformat(normalized)
    if parsed.tzinfo is None or parsed.utcoffset() != _datetime.timedelta(0):
        raise AssertionError(f"{label}: timestamp is not UTC: {stamp!r}")
    low = not_before - _datetime.timedelta(seconds=10)
    high = not_after + _datetime.timedelta(seconds=10)
    if not (low <= parsed.astimezone(_datetime.timezone.utc) <= high):
        raise AssertionError(
            f"{label}: wall-clock timestamp {stamp!r} outside [{low.isoformat()}, {high.isoformat()}]"
        )


@case(
    "SUB-05-upload-multipart-mime-and-metadata",
    "one POST with multipart/mixed bytes, MIME matrix, HTML rich text, JSON/human success and response projection",
    "SUB-05",
    "SUB-06",
)
def sub_05_upload_multipart_and_metadata(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    answer = make_file(tc, "answer.txt", b"REAL_UPLOAD_BODY")
    failures: list[str] = []

    def _human_success() -> None:
        before = file_state(answer)
        install_routes(tc, standard_routes())
        result = run_submit(
            tc, "8001", "801", answer, yes=True, native_opt_in=True
        )
        expect_exit(result, 0, "human success")
        expect_no_stderr(result, "human success")
        for fragment in (
            "Submitted successfully!",
            "  Submission ID: 9001",
            "  Folder: Assignment 1",
            "  Course: Signals & Systems",
            "  File: answer.txt",
            f"  Submitted at: {SUBMITTED_AT}",
        ):
            if fragment not in result.stdout:
                raise AssertionError(f"human success missing {fragment!r}: {result.stdout[:500]!r}")
        _assert_upload_requests(result, cookies, "human success")
        _assert_multipart_file(
            _post_request(result, "human success"),
            filename="answer.txt",
            file_bytes=b"REAL_UPLOAD_BODY",
            label="human success",
        )
        if file_state(answer) != before:
            raise AssertionError("human success changed the local file")
        assert_no_secrets_in_result(result, secrets, "human success")

    _check(failures, "human-success", _human_success)

    uploads: list[tuple[str, bytes, str]] = [
        ('payload "v1" & <final>.bin', b"\x00\x01\xff\xfeBIN\r\n", "application/octet-stream"),
        ("report.pdf", b"%PDF-1.4\nbinary\x00\xff", "application/pdf"),
        ("photo.JPEG", b"\xff\xd8\xff\xe0JPEGDATA", "image/jpeg"),
        ("archive.tar.gz", b"TAR\x00DATA", "application/x-tar"),
    ]
    for filename, body, mime in uploads:
        def _upload(
            filename: str = filename,
            body: bytes = body,
            mime: str = mime,
        ) -> None:
            label = f"upload {filename}"
            path = make_file(tc, filename, body)
            before = file_state(path)
            install_routes(tc, standard_routes())
            result = run_submit(
                tc, "8001", "801", path, json_output=True, yes=True, native_opt_in=True
            )
            expect_no_stderr(result, label)
            data = parse_success(tc, result, label)
            expected = _expected_success(file_name=filename, size=len(body))
            if data != expected:
                raise AssertionError(f"{label}: success data mismatch: {data!r} != {expected!r}")
            _assert_upload_requests(result, cookies, label)
            _assert_multipart_file(
                _post_request(result, label),
                filename=filename,
                file_bytes=body,
                label=label,
                mime=mime,
            )
            if file_state(path) != before:
                raise AssertionError(f"{label}: upload changed the local file")
            assert_no_secrets_in_result(result, secrets, label)
            assert_no_secrets_in_config(tc, secrets)

        _check(failures, f"upload-{filename}", _upload)

    response_variants: list[tuple[str, dict[str, Any], Any, str | None]] = [
        ("missing-submitted-at", {"submissionId": 9002}, 9002, None),
        (
            "unsafe-submitted-at",
            {"submissionId": 9002, "submittedAt": "bad\ntimestamp SECRET_TS"},
            9002,
            None,
        ),
        ("null-id", {"submissionId": None, "submittedAt": SUBMITTED_AT}, None, SUBMITTED_AT),
        ("bool-id", {"submissionId": True, "submittedAt": SUBMITTED_AT}, None, SUBMITTED_AT),
        (
            "object-id",
            {"submissionId": {"id": 1}, "submittedAt": SUBMITTED_AT},
            None,
            SUBMITTED_AT,
        ),
        (
            "overflow-id",
            {"submissionId": 9223372036854775808, "submittedAt": SUBMITTED_AT},
            None,
            SUBMITTED_AT,
        ),
    ]
    for label, payload, expected_id, expected_stamp in response_variants:
        def _variant(
            label: str = label,
            payload: dict[str, Any] = payload,
            expected_id: Any = expected_id,
            expected_stamp: str | None = expected_stamp,
        ) -> None:
            not_before = _datetime.datetime.now(_datetime.timezone.utc)
            install_routes(tc, standard_routes(post_reply=json_reply(payload)))
            result = run_submit(
                tc, "8001", "801", answer, json_output=True, yes=True, native_opt_in=True
            )
            not_after = _datetime.datetime.now(_datetime.timezone.utc)
            expect_no_stderr(result, label)
            data = parse_success(tc, result, label)
            if data.get("submission_id") != expected_id:
                raise AssertionError(
                    f"{label}: submission_id mismatch: {data.get('submission_id')!r} != {expected_id!r}"
                )
            if data.get("folder_id") != 801 or data.get("course_id") != 8001:
                raise AssertionError(f"{label}: ids mismatch: {data!r}")
            if data.get("folder_name") != "Assignment 1" or data.get("course_name") != "Signals & Systems":
                raise AssertionError(f"{label}: names mismatch: {data!r}")
            if data.get("file") != {"name": "answer.txt", "size_bytes": len(b"REAL_UPLOAD_BODY")}:
                raise AssertionError(f"{label}: file info mismatch: {data!r}")
            stamp = data.get("submitted_at")
            if not isinstance(stamp, str):
                raise AssertionError(f"{label}: submitted_at is not a string: {stamp!r}")
            if expected_stamp is not None:
                if stamp != expected_stamp:
                    raise AssertionError(f"{label}: submitted_at {stamp!r} != {expected_stamp!r}")
            else:
                _wall_clock_check(stamp, not_before, not_after, label)
            _assert_upload_requests(result, cookies, label)
            _assert_multipart_file(
                _post_request(result, label),
                filename="answer.txt",
                file_bytes=b"REAL_UPLOAD_BODY",
                label=label,
            )
            assert_no_markers(result, ["SECRET_TS"], label)
            assert_no_secrets_in_result(result, secrets, label)

        _check(failures, f"response-{label}", _variant)

    def _human_null_id() -> None:
        install_routes(
            tc,
            standard_routes(
                post_reply=json_reply({"submissionId": None, "submittedAt": SUBMITTED_AT})
            ),
        )
        result = run_submit(tc, "8001", "801", answer, yes=True, native_opt_in=True)
        expect_exit(result, 0, "human null id")
        expect_no_stderr(result, "human null id")
        for fragment in (
            "Submitted successfully!",
            "  Submission ID: None",
            "  Folder: Assignment 1",
            "  Course: Signals & Systems",
            "  File: answer.txt",
            f"  Submitted at: {SUBMITTED_AT}",
        ):
            if fragment not in result.stdout:
                raise AssertionError(
                    f"human null id missing {fragment!r}: {result.stdout[:500]!r}"
                )
        _assert_upload_requests(result, cookies, "human null id")
        _assert_multipart_file(
            _post_request(result, "human null id"),
            filename="answer.txt",
            file_bytes=b"REAL_UPLOAD_BODY",
            label="human null id",
        )

    _check(failures, "human-null-id", _human_null_id)
    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-05/SUB-06 upload metadata failed", failures)
    return {"checks": 12}


@case(
    "SUB-05-large-file-upload",
    "file above 16 MiB uploads on both targets as one POST with exact multipart bytes",
    "SUB-05",
)
def sub_05_large_file_upload(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    size = 16 * 1024 * 1024 + 4097
    pattern = bytes(range(256))
    expected_bytes = (pattern * ((size // len(pattern)) + 1))[:size]
    large = make_file(tc, "large-upload.bin", expected_bytes)
    if tc.is_native:
        install_routes(tc, standard_routes())
        refused = run_submit(
            tc, "8001", "801", large, json_output=True, yes=True, native_opt_in=False
        )
        assert_failure_json(
            tc, refused, "large upload opt-in", NEEDS_OPT_IN_MESSAGE, expected_code="refused"
        )
        if refused.requests:
            raise AssertionError("large upload opt-in refusal reached the network")
    install_routes(tc, standard_routes())
    result = run_submit(
        tc, "8001", "801", large, json_output=True, yes=True, native_opt_in=True, timeout=60
    )
    expect_no_stderr(result, "large upload")
    data = parse_success(tc, result, "large upload")
    expected_data = _expected_success(file_name="large-upload.bin", size=size)
    if data != expected_data:
        raise AssertionError(
            f"large upload: success data mismatch: {data!r} != {expected_data!r}"
        )
    _assert_upload_requests(result, cookies, "large upload")
    _assert_multipart_file(
        _post_request(result, "large upload"),
        filename="large-upload.bin",
        file_bytes=expected_bytes,
        label="large upload",
        mime="application/octet-stream",
    )
    if large.stat().st_size != size:
        raise AssertionError("large upload changed the local file")
    assert_no_secrets_in_result(result, secrets, "large upload")
    assert_no_secrets_in_config(tc, secrets)
    return {"checks": 6, "file_size": size}


@case(
    "SUB-05-unsafe-filename-rejected-before-post",
    "whitespace and control-character filenames fail after confirmation and before any POST",
    "SUB-05",
    "SUB-06",
)
def sub_05_unsafe_filename(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    failures: list[str] = []
    body = b"UNSAFE_FILENAME_BODY_SECRET"

    def _noninteractive(name: str, json_output: bool, label: str) -> None:
        path = make_file(tc, name, body)
        install_routes(tc, standard_routes())
        result = run_submit(
            tc, "8001", "801", path, json_output=json_output, yes=True, native_opt_in=True
        )
        if json_output:
            assert_failure_json(
                tc, result, label, COMMAND_FAILED, expected_code="validation"
            )
        else:
            assert_human_failure(result, label, COMMAND_FAILED)
        assert_dry_run_requests(result, cookies, label)
        if any(request.method == "POST" for request in result.requests):
            raise AssertionError(f"{label}: unsafe filename reached the POST endpoint")
        assert_no_markers(result, ["UNSAFE_FILENAME_BODY_SECRET", str(path)], label)
        assert_no_secrets_in_result(result, secrets, label)
        assert_no_secrets_in_config(tc, secrets)

    _check(
        failures,
        "whitespace-json",
        lambda: _noninteractive("   ", True, "whitespace json"),
    )
    _check(
        failures,
        "control-human",
        lambda: _noninteractive("bad\nname.txt", False, "control human"),
    )

    def _interactive_confirm_then_fail() -> None:
        label = "interactive unsafe filename"
        path = make_file(tc, "   ", body)
        install_routes(tc, standard_routes())
        argv = submit_argv(
            tc, "8001", "801", path, json_output=True, native_opt_in=True
        )
        result = run_scripted_tty(
            tc,
            argv,
            actions=[TtyAction("Confirm [y/N]: ", "y\n", stream="stderr")],
        )
        _doc, message = parse_failure(
            tc, result, label, expected_code="validation"
        )
        if message != canonical_message(COMMAND_FAILED):
            raise AssertionError(
                f"{label}: failure message mismatch: {message!r} != {COMMAND_FAILED!r}"
            )
        for fragment in (
            "Submit to 'Assignment 1' in 'Signals & Systems'?",
            "Confirm [y/N]: ",
        ):
            if fragment not in result.stderr:
                raise AssertionError(f"{label}: prompt missing {fragment!r}")
        if not result.stderr.endswith(f"Confirm [y/N]: Error: {COMMAND_FAILED}\n"):
            raise AssertionError(
                f"{label}: stderr does not end with prompt and fixed error: {result.stderr[-200:]!r}"
            )
        assert_dry_run_requests(result, cookies, label)
        if any(request.method == "POST" for request in result.requests):
            raise AssertionError(f"{label}: unsafe filename reached the POST endpoint")
        assert_no_markers(result, ["UNSAFE_FILENAME_BODY_SECRET", str(path)], label)

    _check(failures, "interactive-confirm-then-fail", _interactive_confirm_then_fail)
    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-05 unsafe filename failed", failures)
    return {"checks": 3}


# ---------------------------------------------------------------------------
# SUB-01 / SUB-05 — pagination shapes, relative Next, cycles and cap
# ---------------------------------------------------------------------------

@case(
    "SUB-01-pagination-next-shapes-and-limits",
    "absolute, query-only and relative Next canonicalization, shape errors, cycles, foreign origins and 100-page cap",
    "SUB-01",
    "SUB-05",
)
def sub_01_pagination(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    answer = make_file(tc, "answer.txt", b"PAGINATION_BODY")
    failures: list[str] = []

    def _plan(
        label: str,
        routes: dict[tuple[str, str], Any],
        expected: list[tuple[str, str]],
        *,
        course: str = "8001",
        folder: str = "801",
        course_name: str = "Signals & Systems",
        folder_name: str = "Assignment 1",
    ) -> None:
        install_routes(tc, routes)
        result = run_submit(tc, course, folder, answer, json_output=True, dry_run=True)
        expect_no_stderr(result, label)
        data = parse_success(tc, result, label)
        wanted = _expected_dry_run(
            course_name=course_name,
            folder_name=folder_name,
            size=len(b"PAGINATION_BODY"),
        )
        if data != wanted:
            raise AssertionError(f"{label}: dry-run plan mismatch: {data!r} != {wanted!r}")
        assert_requests(result, expected, label, cookies=cookies)
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{label}: dry-run issued a non-GET request")
        assert_no_secrets_in_result(result, secrets, label)

    def _absolute_next() -> None:
        label = "absolute Next"
        list_path = dropbox_list_path(8001)
        absolute = f"{API_LE}/8001/dropbox/folders/?page=2"

        def folder_pages(request: Any) -> Any:
            if request.query == "":
                return json_reply(
                    objects_page(
                        [{"Id": 801, "Name": "Assignment 1", "SubmissionType": 0}],
                        next_url=absolute,
                    )
                )
            if request.query == "page=2":
                return json_reply(
                    objects_page(
                        [{"Id": 803, "Name": "Second Page Folder", "SubmissionType": 0}]
                    )
                )
            return _json(404, {"Message": "unexpected page query"})

        routes = standard_routes(folder_list_reply=folder_pages)
        _plan(
            label,
            routes,
            [
                ("GET", ENROLLMENTS_PATH),
                ("GET", list_path),
                ("GET", f"{list_path}?page=2"),
                ("GET", dropbox_detail_path(8001, 801)),
            ],
        )

    def _query_only_next() -> None:
        label = "query-only Next"
        suffix = "?page=2"

        def enrollment_pages(request: Any) -> Any:
            if request.query == "":
                return json_reply(
                    enrollment_page(
                        [enrollment(8002, "Other Course", "OT1")], next_url=suffix
                    )
                )
            if request.query == "page=2":
                return json_reply(
                    enrollment_page([enrollment(8001, "Paged Signals", "PS1")])
                )
            return _json(404, {"Message": "unexpected page query"})

        routes = standard_routes(enrollment_reply=enrollment_pages)
        _plan(
            label,
            routes,
            [
                ("GET", ENROLLMENTS_PATH),
                ("GET", f"{ENROLLMENTS_PATH}{suffix}"),
                ("GET", dropbox_list_path(8001)),
                ("GET", dropbox_detail_path(8001, 801)),
            ],
            course="Paged Signals",
            course_name="Paged Signals",
        )

    def _relative_next(next_url: str, expected_path: str, label: str) -> None:
        def initial(request: Any) -> Any:
            return json_reply(
                enrollment_page(
                    [enrollment(8002, "Other Course", "OT1")], next_url=next_url
                )
            )

        routes = standard_routes(enrollment_reply=initial)
        routes[("GET", expected_path)] = json_reply(
            enrollment_page([enrollment(8001, "Relative Signals", "RS1")])
        )
        _plan(
            label,
            routes,
            [
                ("GET", ENROLLMENTS_PATH),
                ("GET", expected_path),
                ("GET", dropbox_list_path(8001)),
                ("GET", dropbox_detail_path(8001, 801)),
            ],
            course="Relative Signals",
            course_name="Relative Signals",
        )

    _check(failures, "absolute-next", _absolute_next)
    _check(failures, "query-only-next", _query_only_next)
    _check(
        failures,
        "relative-no-slash-next",
        lambda: _relative_next(
            "extra", "/d2l/api/le/1.93/extra", "relative no slash Next"
        ),
    )
    _check(
        failures,
        "relative-leading-slash-next",
        lambda: _relative_next(
            "/custom/next", "/d2l/api/le/1.93/custom/next", "relative leading slash Next"
        ),
    )

    def _cycle() -> None:
        label = "pagination cycle"
        list_path = dropbox_list_path(8001)

        def folder_pages(request: Any) -> Any:
            if request.query == "":
                return json_reply(
                    objects_page(
                        [{"Id": 801, "Name": "Assignment 1", "SubmissionType": 0}],
                        next_url="?page=2",
                    )
                )
            if request.query == "page=2":
                return json_reply(
                    objects_page(
                        [{"Id": 803, "Name": "Second Page Folder", "SubmissionType": 0}],
                        next_url="?page=2",
                    )
                )
            return _json(404, {"Message": "unexpected page query"})

        install_routes(tc, standard_routes(folder_list_reply=folder_pages))
        result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
        assert_failure_json(tc, result, label, NETWORK_ERROR, expected_code="network")
        assert_requests(
            result,
            [
                ("GET", ENROLLMENTS_PATH),
                ("GET", list_path),
                ("GET", f"{list_path}?page=2"),
            ],
            label,
            cookies=cookies,
        )

    _check(failures, "cycle", _cycle)

    invalid_nexts: list[tuple[str, Any]] = [
        ("non-string-next", 42),
        ("foreign-origin-next", "https://evil.example/next"),
        ("traversal-next", "/d2l/api/le/1.93/../secret"),
        ("fragment-next", "/d2l/api/le/1.93/next#fragment"),
    ]
    for label, next_url in invalid_nexts:
        def _invalid_next(label: str = label, next_url: Any = next_url) -> None:
            install_routes(
                tc,
                standard_routes(
                    enrollment_reply=json_reply(
                        enrollment_page([], next_url=next_url)
                    )
                ),
            )
            result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
            assert_failure_json(tc, result, label, NETWORK_ERROR, expected_code="network")
            assert_requests(
                result, [("GET", ENROLLMENTS_PATH)], label, cookies=cookies
            )

        _check(failures, label, _invalid_next)

    shape_errors: list[tuple[str, Any]] = [
        ("items-not-array", {"Items": "not-a-list"}),
        ("scalar-page", "scalar"),
    ]
    for label, page in shape_errors:
        def _shape_error(label: str = label, page: Any = page) -> None:
            install_routes(tc, standard_routes(enrollment_reply=json_reply(page)))
            result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
            assert_failure_json(tc, result, label, NETWORK_ERROR, expected_code="network")
            assert_requests(
                result, [("GET", ENROLLMENTS_PATH)], label, cookies=cookies
            )

        _check(failures, label, _shape_error)

    def _plain_array() -> None:
        label = "plain array enrollment"
        routes = standard_routes(
            enrollment_reply=json_reply(
                [enrollment(8001, "Array Signals", "AS1")]
            )
        )
        _plan(
            label,
            routes,
            [
                ("GET", ENROLLMENTS_PATH),
                ("GET", dropbox_list_path(8001)),
                ("GET", dropbox_detail_path(8001, 801)),
            ],
            course="Array Signals",
            course_name="Array Signals",
        )

    _check(failures, "plain-array", _plain_array)

    def _page_cap() -> None:
        label = "100-page cap"

        def enrollment_pages(request: Any) -> Any:
            if request.query == "":
                return json_reply(enrollment_page([], next_url="?page=2"))
            match = re.fullmatch(r"page=(\d+)", request.query)
            if match is None:
                return _json(404, {"Message": "unexpected page query"})
            page = int(match.group(1))
            if page <= 100:
                return json_reply(enrollment_page([], next_url=f"?page={page + 1}"))
            return json_reply(enrollment_page([]))

        install_routes(tc, standard_routes(enrollment_reply=enrollment_pages))
        result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
        assert_failure_json(tc, result, label, NETWORK_ERROR, expected_code="network")
        expected = [("GET", ENROLLMENTS_PATH)] + [
            ("GET", f"{ENROLLMENTS_PATH}?page={page}") for page in range(2, 101)
        ]
        assert_requests(result, expected, label, cookies=cookies)

    _check(failures, "page-cap", _page_cap)
    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-01 pagination failed", failures)
    return {"checks": 13}


# ---------------------------------------------------------------------------
# SUB-01 / SUB-05 — lookup HTTP status and payload-shape matrix
# ---------------------------------------------------------------------------

@case(
    "SUB-01-lookup-status-and-payload-errors",
    "enrollment lookup HTTP statuses, login/other redirects, rate-limit retry semantics, malformed JSON/shapes and plain arrays",
    "SUB-01",
    "SUB-05",
)
def sub_01_lookup_errors(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    answer = make_file(tc, "answer.txt", b"LOOKUP_BODY")
    failures: list[str] = []

    def _status_case(
        label: str,
        status: int,
        message: str,
        code: str,
    ) -> None:
        install_routes(
            tc,
            standard_routes(
                enrollment_reply=json_reply(
                    {"Message": "synthetic status"}, status=status
                )
            ),
        )
        result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
        assert_failure_json(tc, result, label, message, expected_code=code)
        assert_requests(
            result,
            [("GET", ENROLLMENTS_PATH)],
            label,
            cookies=cookies,
        )
        assert_no_secrets_in_result(result, secrets, label)

    lookup_statuses = [
        ("lookup-401", 401, SESSION_EXPIRED, "session_expired"),
        ("lookup-403", 403, "Permission denied (HTTP 403).", "permission"),
        ("lookup-404", 404, "Not found (HTTP 404).", "not_found"),
        ("lookup-500", 500, "Remote server error (HTTP 500).", "network"),
        ("lookup-503", 503, "Remote server error (HTTP 503).", "network"),
        ("lookup-400", 400, "Bad Request (HTTP 400).", "validation"),
        ("lookup-409", 409, "Conflict (HTTP 409).", "validation"),
        ("lookup-410", 410, "Gone (HTTP 410).", "validation"),
        ("lookup-422", 422, "Unprocessable Entity (HTTP 422).", "validation"),
    ]
    for label, status, message, code in lookup_statuses:
        _check(
            failures,
            label,
            lambda label=label, status=status, message=message, code=code: _status_case(
                label, status, message, code
            ),
        )

    def _redirect_case(label: str, status: int, location: str, message: str, code: str) -> None:
        reply = Reply(
            status=status,
            headers={"Location": location, "Content-Type": "text/plain"},
            body=b"redirect",
        )
        install_routes(tc, standard_routes(enrollment_reply=reply))
        result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
        assert_failure_json(tc, result, label, message, expected_code=code)
        assert_requests(
            result, [("GET", ENROLLMENTS_PATH)], label, cookies=cookies
        )
        assert_no_markers(result, [location], label)

    _check(
        failures,
        "lookup-login-redirect",
        lambda: _redirect_case(
            "lookup login redirect",
            302,
            "/d2l/login",
            SESSION_EXPIRED,
            "session_expired",
        ),
    )
    _check(
        failures,
        "lookup-other-redirect",
        lambda: _redirect_case(
            "lookup other redirect",
            302,
            "https://evil.example/redirect",
            UNEXPECTED_REDIRECT,
            "network",
        ),
    )

    def _lookup_429() -> None:
        label = "lookup 429"
        install_routes(
            tc,
            standard_routes(
                enrollment_reply=json_reply(
                    {"Message": "synthetic rate limit"},
                    status=429,
                    headers={"Retry-After": "0"},
                )
            ),
        )
        result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
        assert_failure_json(
            tc,
            result,
            label,
            "Rate limited (HTTP 429).",
            expected_code="rate_limited",
        )
        if tc.is_native:
            assert_requests(
                result, [("GET", ENROLLMENTS_PATH)], label, cookies=cookies
            )
        else:
            # Reference GETs retry 429 with backoff; native lookup is one-shot.
            if not result.requests:
                raise AssertionError(f"{label}: reference did not request the lookup")
            if len(result.requests) > 4:
                raise AssertionError(f"{label}: reference made too many attempts")
            for request in result.requests:
                if request.method != "GET" or request.path != ENROLLMENTS_PATH:
                    raise AssertionError(f"{label}: unexpected lookup retry request")

    _check(failures, "lookup-429", _lookup_429)

    def _malformed(label: str, reply: Any) -> None:
        install_routes(tc, standard_routes(enrollment_reply=reply))
        result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
        assert_failure_json(tc, result, label, NETWORK_ERROR, expected_code="network")
        assert_requests(
            result, [("GET", ENROLLMENTS_PATH)], label, cookies=cookies
        )

    _check(
        failures,
        "lookup-invalid-json",
        lambda: _malformed("lookup invalid json", text_reply("not json", status=200)),
    )
    _check(
        failures,
        "lookup-non-utf8",
        lambda: _malformed(
            "lookup non utf8",
            Reply(
                status=200,
                headers={"Content-Type": "application/json"},
                body=b"\xff\xfe",
            ),
        ),
    )
    _check(
        failures,
        "lookup-items-not-array",
        lambda: _malformed(
            "lookup items not array",
            json_reply({"Items": "not-a-list"}),
        ),
    )
    _check(
        failures,
        "lookup-scalar-page",
        lambda: _malformed("lookup scalar page", json_reply("scalar")),
    )

    def _plain_array() -> None:
        label = "lookup plain array"
        install_routes(
            tc,
            standard_routes(
                enrollment_reply=json_reply(
                    [enrollment(8001, "Array Signals", "AS1")]
                )
            ),
        )
        result = run_submit(
            tc, "Array Signals", "801", answer, json_output=True, dry_run=True
        )
        expect_no_stderr(result, label)
        data = parse_success(tc, result, label)
        wanted = _expected_dry_run(
            course_name="Array Signals", size=len(b"LOOKUP_BODY")
        )
        if data != wanted:
            raise AssertionError(f"{label}: plan mismatch: {data!r} != {wanted!r}")
        assert_requests(
            result,
            [
                ("GET", ENROLLMENTS_PATH),
                ("GET", dropbox_list_path(8001)),
                ("GET", dropbox_detail_path(8001, 801)),
            ],
            label,
            cookies=cookies,
        )

    _check(failures, "lookup-plain-array", _plain_array)
    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-01 lookup errors failed", failures)
    return {"checks": 17}


# ---------------------------------------------------------------------------
# SUB-05 / SUB-06 — POST statuses, malformed outcomes and transport drop
# ---------------------------------------------------------------------------

@case(
    "SUB-05-post-statuses-and-outcomes",
    "POST permission/not-found/session/redirect/rate-limit/status errors, unknown outcomes, never echoed response bodies",
    "SUB-05",
    "SUB-06",
)
def sub_05_post_statuses(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    body = b"POST_STATUS_BODY_SECRET"
    answer = make_file(tc, "answer.txt", body)
    post_secret = "POST_ERROR_BODY_SECRET"
    failures: list[str] = []

    def _post_case(label: str, reply: Any, message: str, code: str) -> None:
        install_routes(tc, standard_routes(post_reply=reply))
        result = run_submit(
            tc, "8001", "801", answer, json_output=True, yes=True, native_opt_in=True
        )
        assert_failure_json(tc, result, label, message, expected_code=code)
        _assert_upload_requests(result, cookies, label)
        assert_no_markers(
            result,
            [post_secret, "POST_STATUS_BODY_SECRET", str(answer)],
            label,
        )
        assert_no_secrets_in_result(result, secrets, label)

    post_cases: list[tuple[str, Any, str, str]] = []
    post_cases.extend(
        [
            (
                "post-302-login",
                Reply(
                    status=302,
                    headers={"Location": "/d2l/login"},
                    body=post_secret.encode(),
                ),
                SESSION_EXPIRED,
                "session_expired",
            ),
            (
                "post-301-login",
                Reply(
                    status=301,
                    headers={"Location": "https://lighthouse.manipal.edu/d2l/login"},
                    body=post_secret.encode(),
                ),
                SESSION_EXPIRED,
                "session_expired",
            ),
            (
                "post-307-other-redirect",
                Reply(
                    status=307,
                    headers={"Location": "https://evil.example/after"},
                    body=post_secret.encode(),
                ),
                UNEXPECTED_REDIRECT,
                "network",
            ),
            (
                "post-401",
                json_reply({"Message": post_secret}, status=401),
                SESSION_EXPIRED,
                "session_expired",
            ),
            (
                "post-403",
                json_reply({"Message": post_secret}, status=403),
                PERMISSION_SUBMIT,
                "permission",
            ),
            (
                "post-404",
                json_reply({"Message": post_secret}, status=404),
                FOLDER_NOT_FOUND,
                "not_found",
            ),
            (
                "post-429",
                json_reply({"Message": post_secret}, status=429),
                RATE_LIMITED_SUBMIT,
                "rate_limited",
            ),
            (
                "post-500",
                json_reply({"Message": post_secret}, status=500),
                "Remote server error (HTTP 500).",
                "network",
            ),
            (
                "post-502",
                json_reply({"Message": post_secret}, status=502),
                "Remote server error (HTTP 502).",
                "network",
            ),
            (
                "post-400",
                json_reply({"Message": post_secret}, status=400),
                "Bad Request (HTTP 400).",
                "validation",
            ),
            (
                "post-422",
                json_reply({"Message": post_secret}, status=422),
                "Unprocessable Entity (HTTP 422).",
                "validation",
            ),
            (
                "post-204",
                Reply(status=204, headers={}, body=b""),
                OUTCOME_UNKNOWN,
                "unknown_outcome",
            ),
            (
                "post-invalid-json",
                text_reply(f"not json {post_secret}", status=200),
                OUTCOME_UNKNOWN,
                "unknown_outcome",
            ),
            (
                "post-non-object",
                json_reply([post_secret]),
                OUTCOME_UNKNOWN,
                "unknown_outcome",
            ),
        ]
    )
    for label, reply, message, code in post_cases:
        _check(
            failures,
            label,
            lambda label=label, reply=reply, message=message, code=code: _post_case(
                label, reply, message, code
            ),
        )

    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-05 POST statuses failed", failures)
    return {"checks": 14}


@case(
    "SUB-05-post-transport-drop-no-retry",
    "dropped POST connection surfaces network error after exactly one POST attempt",
    "SUB-05",
)
def sub_05_post_drop(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    body = b"DROP_POST_BODY_SECRET"
    answer = make_file(tc, "answer.txt", body)
    label = "post drop"

    def _drop(_request: Any) -> Any:
        raise DropConnection("synthetic dropped POST connection")

    install_routes(tc, standard_routes(post_reply=_drop))
    with mute_fixture_errors(tc.fixture):
        result = run_submit(
            tc,
            "8001",
            "801",
            answer,
            json_output=True,
            yes=True,
            native_opt_in=True,
            timeout=60.0,
        )
    assert_failure_json(tc, result, label, NETWORK_ERROR, expected_code="network")
    _assert_upload_requests(result, cookies, label)
    assert_no_markers(
        result, ["DROP_POST_BODY_SECRET", str(answer), "synthetic dropped"], label
    )
    assert_no_secrets_in_result(result, secrets, label)
    assert_no_secrets_in_config(tc, secrets)
    return {"checks": 1}


# ---------------------------------------------------------------------------
# SUB-03 / SUB-07 — session stores, read-only dry-run and legacy migration
# ---------------------------------------------------------------------------

@case(
    "SUB-03-session-read-only-and-legacy-migration",
    "missing/corrupt/locked/legacy session handling, dry-run never migrates, real legacy migration and no-key failure",
    "SUB-03",
    "SUB-07",
)
def sub_03_session_stores(tc: Any) -> dict[str, Any]:
    answer = make_file(tc, "answer.txt", b"SESSION_BODY")
    failures: list[str] = []
    unlock_warning = canonical_message(
        "Warning: stored cookies could not be unlocked. Set "
        "LH_SECRETS_PASSPHRASE to the same value or unlock your system keyring, "
        "then run: lh auth login"
    )
    legacy_ignored_warning = canonical_message(
        "Warning: legacy plaintext cookies are ignored in read-only mode. "
        "Run: lh auth login"
    )
    legacy_not_sealed_warning = canonical_message(
        "Warning: legacy plaintext cookies were not used because they could not "
        "be sealed. Configure LH_SECRETS_PASSPHRASE or an OS keyring, then run: "
        "lh auth login"
    )
    error_line = canonical_message(f"Error: {SESSION_EXPIRED}")

    def _lines(result: Any) -> list[str]:
        return [
            canonical_message(line)
            for line in result.stderr.splitlines()
            if line.strip()
        ]

    def _write_legacy(cookies: dict[str, str]) -> None:
        path = tc.cookie_file
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text(
            json.dumps(
                {
                    "cookies": cookies,
                    "extracted_at": "2026-05-10T00:00:00+00:00",
                }
            ),
            encoding="utf-8",
        )
        path.chmod(0o600)

    def _session_failure(
        label: str,
        *,
        dry_run: bool,
        warning: str | None,
        passphrase: str | None = "DEFAULT",
    ) -> Any:
        install_routes(tc, standard_routes())
        kwargs: dict[str, Any] = {
            "json_output": True,
            "dry_run": dry_run,
            "yes": not dry_run,
            "native_opt_in": not dry_run,
        }
        if passphrase != "DEFAULT":
            kwargs["passphrase"] = passphrase
        result = run_submit(tc, "8001", "801", answer, **kwargs)
        assert_failure_json(
            tc,
            result,
            label,
            SESSION_EXPIRED,
            expected_code="session_expired",
        )
        expected_lines = [warning, error_line] if warning else [error_line]
        if _lines(result) != expected_lines:
            raise AssertionError(
                f"{label}: stderr lines mismatch: {_lines(result)!r} != {expected_lines!r}"
            )
        if result.requests:
            raise AssertionError(f"{label}: session failure contacted the fixture")
        return result

    def _missing_dry_run() -> None:
        before = tree_state(tc.config)
        _session_failure("missing dry-run", dry_run=True, warning=None)
        if tree_state(tc.config) != before:
            raise AssertionError("missing dry-run created config state")

    def _missing_real() -> None:
        before = tree_state(tc.config)
        _session_failure("missing real", dry_run=False, warning=None)
        if tree_state(tc.config) != before:
            raise AssertionError("missing real created config state")

    _check(failures, "missing-dry-run", _missing_dry_run)
    _check(failures, "missing-real", _missing_real)

    cookies, secrets = seed_cookies(tc)
    sealed_bytes = tc.cookie_file.read_bytes()

    def _corrupt_dry_run() -> None:
        tc.cookie_file.write_bytes(b"{not-json\xff")
        tc.cookie_file.chmod(0o600)
        before = file_state(tc.cookie_file)
        tree_before = tree_state(tc.config)
        _session_failure("corrupt dry-run", dry_run=True, warning=None)
        if file_state(tc.cookie_file) != before or tree_state(tc.config) != tree_before:
            raise AssertionError("corrupt dry-run changed config state")

    def _legacy_dry_run() -> None:
        _write_legacy(cookies)
        before = file_state(tc.cookie_file)
        tree_before = tree_state(tc.config)
        _session_failure(
            "legacy dry-run",
            dry_run=True,
            warning=legacy_ignored_warning,
        )
        if file_state(tc.cookie_file) != before or tree_state(tc.config) != tree_before:
            raise AssertionError("legacy dry-run changed config state")

    def _locked_dry_run() -> None:
        tc.cookie_file.write_bytes(sealed_bytes)
        tc.cookie_file.chmod(0o600)
        before = file_state(tc.cookie_file)
        tree_before = tree_state(tc.config)
        _session_failure(
            "locked dry-run",
            dry_run=True,
            warning=unlock_warning,
            passphrase="WRONG_SYNTHETIC_PASSPHRASE",
        )
        if file_state(tc.cookie_file) != before or tree_state(tc.config) != tree_before:
            raise AssertionError("locked dry-run changed config state")

    _check(failures, "corrupt-dry-run", _corrupt_dry_run)
    _check(failures, "legacy-dry-run", _legacy_dry_run)
    _check(failures, "locked-dry-run", _locked_dry_run)

    def _legacy_real_migrates() -> None:
        label = "legacy real migration"
        _write_legacy(cookies)
        before = file_state(tc.cookie_file)
        if before is None:
            raise AssertionError(f"{label}: legacy cookie file was not created")
        install_routes(tc, standard_routes())
        result = run_submit(
            tc, "8001", "801", answer, json_output=True, yes=True, native_opt_in=True
        )
        expect_no_stderr(result, label)
        data = parse_success(tc, result, label)
        expected = _expected_success(
            file_name="answer.txt", size=len(b"SESSION_BODY")
        )
        if data != expected:
            raise AssertionError(f"{label}: success data mismatch: {data!r} != {expected!r}")
        _assert_upload_requests(result, cookies, label)
        after = file_state(tc.cookie_file)
        if after is None or after[0] == before[0]:
            raise AssertionError(f"{label}: legacy cookie file was not rewritten")
        try:
            sealed = json.loads(after[0].decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise AssertionError(f"{label}: migrated file is not JSON") from None
        if not isinstance(sealed, dict) or not isinstance(sealed.get("ciphertext"), str):
            raise AssertionError(f"{label}: migrated file lacks ciphertext")
        if after[1] != 0o600:
            raise AssertionError(f"{label}: migrated file mode is {oct(after[1])}, not 0600")
        raw = after[0]
        for value in cookies.values():
            if value.encode("utf-8") in raw:
                raise AssertionError(f"{label}: migrated file still contains plaintext cookie values")
        assert_no_secrets_in_config(tc, secrets)

    _check(failures, "legacy-real-migrates", _legacy_real_migrates)

    def _legacy_real_no_key() -> None:
        label = "legacy real no key"
        _write_legacy(cookies)
        before = file_state(tc.cookie_file)
        _session_failure(
            label,
            dry_run=False,
            warning=legacy_not_sealed_warning,
            passphrase=None,
        )
        if file_state(tc.cookie_file) != before:
            raise AssertionError(f"{label}: unsealed legacy cookie file changed")

    _check(failures, "legacy-real-no-key", _legacy_real_no_key)
    _raise_collected("SUB-03 session store failed", failures)
    return {"checks": 7}


# ---------------------------------------------------------------------------
# SUB-07 / SUB-08 — loopback route isolation, help and usage errors
# ---------------------------------------------------------------------------

@case(
    "SUB-07-loopback-route-isolation-and-help",
    "fixture routes accept only canonical-to-loopback mappings, fail closed on unusable routes, and help documents remote write and opt-in",
    "SUB-07",
    "SUB-08",
)
def sub_07_loopback_and_help(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    answer = make_file(tc, "answer.txt", b"LOOPBACK_BODY")
    failures: list[str] = []

    def _loopback_requests() -> None:
        label = "loopback dry-run"
        install_routes(tc, standard_routes())
        result = run_submit(tc, "8001", "801", answer, json_output=True, dry_run=True)
        expect_no_stderr(result, label)
        data = parse_success(tc, result, label)
        expected = _expected_dry_run(size=len(b"LOOPBACK_BODY"))
        if data != expected:
            raise AssertionError(f"{label}: plan mismatch: {data!r} != {expected!r}")
        assert_dry_run_requests(result, cookies, label)
        if ORIGIN not in tc.native_routes:
            raise AssertionError(f"{label}: canonical origin missing from route map")
        for origin, loopback in tc.native_routes.items():
            if not re.fullmatch(r"https://127\.0\.0\.1:\d+", loopback):
                raise AssertionError(
                    f"{label}: route {origin!r} does not target loopback: {loopback!r}"
                )

    _check(failures, "loopback-requests", _loopback_requests)

    if tc.is_native:
        route_failures = [
            ("non-loopback-route", json.dumps({ORIGIN: ORIGIN}), None),
            (
                "http-loopback-route",
                json.dumps({ORIGIN: "http://127.0.0.1:9"}),
                None,
            ),
            ("invalid-routes-json", "{not json", None),
            ("empty-routes", json.dumps({}), None),
            ("unset-routes", None, None),
            (
                "missing-ca-file",
                None,
                {"LH_TEST_CA_FILE": str(tc.tmp / "missing-ca.pem")},
            ),
        ]
        for label, routes_text, extra_env in route_failures:
            def _tamper(
                label: str = label,
                routes_text: str | None = routes_text,
                extra_env: dict[str, str] | None = extra_env,
            ) -> None:
                env: dict[str, str | None] = {}
                if extra_env:
                    env.update(extra_env)
                if routes_text is not None:
                    env["LH_TEST_ROUTES"] = routes_text
                if label == "unset-routes":
                    env["LH_TEST_ROUTES"] = None
                install_routes(tc, standard_routes())
                result = run_submit(
                    tc,
                    "8001",
                    "801",
                    answer,
                    json_output=True,
                    dry_run=True,
                    extra_env=env,
                )
                assert_failure_json(
                    tc, result, label, NETWORK_ERROR, expected_code="network"
                )
                if result.requests:
                    raise AssertionError(
                        f"{label}: unusable routes still reached the fixture"
                    )
                assert_no_markers(
                    result,
                    ["https://", "127.0.0.1", "lighthouse.manipal.edu"],
                    label,
                )

            _check(failures, label, _tamper)

    def _submit_help() -> None:
        label = "submit help"
        install_routes(tc, standard_routes())
        argv = (
            ["assignment", "submit", "--help"]
            if tc.is_native
            else ["submit", "--help"]
        )
        result = tc.run(argv)
        expect_exit(result, 0, label)
        expect_no_stderr(result, label)
        for fragment in ("Usage:", "REMOTE WRITE", "--file", "--yes", "--dry-run", "--json"):
            if fragment not in result.stdout:
                raise AssertionError(
                    f"{label}: help missing {fragment!r}: {result.stdout[:800]!r}"
                )
        if tc.is_native:
            for fragment in ("--allow-real-submission", "never retried"):
                if fragment not in result.stdout:
                    raise AssertionError(f"{label}: native help missing {fragment!r}")
        else:
            if "--allow-real-submission" in result.stdout:
                raise AssertionError(f"{label}: reference help leaked native opt-in flag")
        if result.requests:
            raise AssertionError(f"{label}: help contacted the fixture")

    _check(failures, "submit-help", _submit_help)

    if tc.is_native:
        for label, argv in (
            ("assignment-alias", ["assignment"]),
            ("assignment-help", ["assignment", "--help"]),
        ):
            def _assignment_help(label: str = label, argv: list[str] = argv) -> None:
                install_routes(tc, standard_routes())
                result = tc.run(argv)
                expect_exit(result, 0, label)
                expect_no_stderr(result, label)
                for fragment in (
                    "Usage: lh assignment submit",
                    "REMOTE WRITE",
                    "--allow-real-submission",
                    "--dry-run",
                ):
                    if fragment not in result.stdout:
                        raise AssertionError(
                            f"{label}: output missing {fragment!r}: {result.stdout[:800]!r}"
                        )
                if result.requests:
                    raise AssertionError(f"{label}: help contacted the fixture")

            _check(failures, label, _assignment_help)

    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-07 loopback/help failed", failures)
    return {"checks": 10 if tc.is_native else 2}


@case(
    "SUB-08-usage-errors-and-file-option-forms",
    "parser failures never echo values, JSON exit 1 vs human exit 2, bare -- semantics, and -f/--file forms",
    "SUB-08",
    "SUB-07",
)
def sub_08_usage(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    answer = make_file(tc, "answer.txt", b"OPTION_FORM_BODY")
    failures: list[str] = []

    def _argv(rest: list[str]) -> list[str]:
        return ["assignment", "submit", *rest] if tc.is_native else ["submit", *rest]

    def _usage(
        label: str,
        rest: list[str],
        *,
        json_mode: bool,
        exit_code: int = 1,
        markers: list[str] | None = None,
    ) -> None:
        install_routes(tc, standard_routes())
        result = tc.run(_argv(rest))
        if json_mode:
            assert_failure_json(
                tc,
                result,
                label,
                USAGE_MESSAGE,
                expected_code="usage",
                exit_code=exit_code,
            )
        else:
            assert_human_failure(
                result, label, USAGE_MESSAGE, exit_code=exit_code
            )
        if result.requests:
            raise AssertionError(f"{label}: usage error contacted the fixture")
        if markers:
            assert_no_markers(result, markers, label)

    usage_cases = [
        ("missing-file-json", ["8001", "801", "--json"], True, 1, None),
        ("missing-file-human", ["8001", "801"], False, 2, None),
        (
            "unknown-option-json",
            ["8001", "801", "--file", "SECRET_PATH_MARKER", "--bogus", "--json"],
            True,
            1,
            ["SECRET_PATH_MARKER", "--bogus"],
        ),
        (
            "unknown-option-human",
            ["8001", "801", "--file", "SECRET_PATH_MARKER", "--bogus"],
            False,
            2,
            ["SECRET_PATH_MARKER", "--bogus"],
        ),
        (
            "missing-value-json",
            ["8001", "801", "--json", "--file"],
            True,
            1,
            None,
        ),
        (
            "bare-double-dash-json-data",
            ["8001", "801", "--file", str(answer), "--", "--json"],
            False,
            2,
            [str(answer), "--json"],
        ),
        (
            "missing-positional-json",
            ["8001", "--file", str(answer), "--json"],
            True,
            1,
            [str(answer)],
        ),
        (
            "extra-positional-human",
            ["8001", "801", "EXTRA_POS_MARKER", "--file", str(answer)],
            False,
            2,
            [str(answer), "EXTRA_POS_MARKER"],
        ),
    ]
    for label, rest, json_mode, exit_code, markers in usage_cases:
        _check(
            failures,
            label,
            lambda label=label, rest=rest, json_mode=json_mode, exit_code=exit_code, markers=markers: (
                _usage(
                    label,
                    rest,
                    json_mode=json_mode,
                    exit_code=exit_code,
                    markers=markers,
                )
            ),
        )

    def _option_value_not_an_option() -> None:
        label = "file-consumes-option-like-value"
        install_routes(tc, standard_routes())
        result = tc.run(_argv(["8001", "801", "--file", "--json"]))
        assert_human_failure(result, label, FILE_NOT_FOUND, exit_code=1)
        if result.requests:
            raise AssertionError(f"{label}: missing file lookup contacted the fixture")
        assert_no_markers(result, ["--file", "--json"], label)

    _check(failures, "file-consumes-option-like-value", _option_value_not_an_option)

    option_forms = [
        ("short-separate", ["-f", "answer.txt"]),
        ("long-equals", ["--file=answer.txt"]),
        ("short-attached", ["-fanswer.txt"]),
    ]
    for label, tokens in option_forms:
        def _form(label: str = label, tokens: list[str] = tokens) -> None:
            install_routes(tc, standard_routes())
            result = tc.run(
                _argv(["8001", "801", *tokens, "--dry-run", "--json"])
            )
            expect_no_stderr(result, label)
            data = parse_success(tc, result, label)
            expected = _expected_dry_run(size=len(b"OPTION_FORM_BODY"))
            if data != expected:
                raise AssertionError(f"{label}: plan mismatch: {data!r} != {expected!r}")
            assert_dry_run_requests(result, cookies, label)
            assert_no_secrets_in_result(result, secrets, label)

        _check(failures, label, _form)

    assert_no_secrets_in_config(tc, secrets)
    _raise_collected("SUB-08 usage/file forms failed", failures)
    return {"checks": 12}
