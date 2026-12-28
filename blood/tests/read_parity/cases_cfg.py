"""Reference comparison cases for CFG-01..CFG-13 (config + catalog reads)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .support import (
    ENROLLMENTS_PATH,
    ORIGIN,
    SEMESTERS_PATH,
    WHOAMI_PATH,
    Case,
    TargetCase,
    assert_config_saved,
    assert_error_line,
    assert_failure_payload,
    assert_human_canonical_contains,
    assert_human_contains,
    assert_json_doc_equals,
    assert_no_secrets_in_result,
    assert_private_config,
    assert_requests,
    case_registry,
    canonical_message,
    config_path,
    ensure_private_config_dir,
    enrollment,
    enrollment_page,
    expect_exit,
    expect_no_stderr,
    expect_stdout_empty,
    install_routes,
    json_reply,
    parse_failure,
    parse_success,
    parse_usage_failure,
    read_course_config,
    run_config,
    run_course_list,
    run_grade_list,
    run_raw,
    run_semester_list,
    seed_cookies,
    stderr_error_line,
    write_course_config,
    write_raw_config,
)

CASES, case = case_registry()


def _assert_reference_payload_fields(
    tc: TargetCase, raw_doc: Any, expected: dict[str, Any], label: str
) -> None:
    assert_failure_payload(tc, raw_doc, expected, label)


def _assert_error_line(result: Any, expected: str, label: str) -> None:
    assert_error_line(result, expected, label)


def _assert_secret_absent(result: Any, sentinel: str, label: str) -> None:
    if sentinel in result.stdout or sentinel in result.stderr:
        raise AssertionError(f"{label}: sentinel leaked into output")


# ---------------------------------------------------------------------------
# CFG-01 / CFG-06: interactive setup
# ---------------------------------------------------------------------------

@case("CFG-01", "config course setup interactive selection, semester labels and clean cancel", "CFG-01")
def cfg_01_setup(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    items = [
        enrollment(1002, "Algorithms", "CS202"),
        enrollment(1001, "Intro to CS", "CS101"),
        enrollment(1003, "Data Structures", "CS203"),
        enrollment(2000, "Lab Section", "SEC", type_code="Section"),
    ]
    routes = {("GET", ENROLLMENTS_PATH): json_reply(enrollment_page(items))}
    install_routes(tc, routes)
    write_course_config(
        tc,
        {
            "1001": {"name": "Intro Old", "semester": "Sem IV"},
            "9999": {"name": "Legacy", "semester": "Old"},
        },
    )

    # all -> sorted ID order; empty label keeps existing semester.
    all_run = run_config(tc, "setup", stdin="all\n\nSem V\nSem VI\n")
    expect_no_stderr(all_run, "CFG-01 all")
    assert_human_canonical_contains(
        all_run,
        [
            "Available courses (from API):",
            "Enrolled Courses (3)",
            "ID",
            "Name",
            "Code",
            "Tracked",
            "1001",
            "Intro to CS",
            "-> Sem IV",
            "1002",
            "Algorithms",
            "1003",
            "Data Structures",
            "Select courses to track",
            "Semester for Intro to CS (1001) [Sem IV]:",
            "Semester for Algorithms (1002):",
            "Semester for Data Structures (1003):",
            "Updated tracking config: 3 course(s) updated.",
            "View tracked courses: lighthouse config courses --list",
        ],
        "CFG-01 all",
    )
    if "Lab Section" in all_run.stdout or "SEC" in all_run.stdout:
        raise AssertionError("CFG-01 all displayed a non-Course Offering enrollment")
    assert_requests(all_run, [("GET", ENROLLMENTS_PATH)], "CFG-01 all", cookies=cookies)
    assert_no_secrets_in_result(all_run, secrets, "CFG-01 all")
    assert_config_saved(
        tc,
        {
            "9999": {"name": "Legacy", "semester": "Old"},
            "1001": {"name": "Intro to CS", "semester": "Sem IV"},
            "1002": {"name": "Algorithms", "semester": "Sem V"},
            "1003": {"name": "Data Structures", "semester": "Sem VI"},
        },
    )
    assert_private_config(tc)

    before = config_path(tc).read_bytes()
    install_routes(tc, routes)
    empty_run = run_config(tc, "setup", stdin="\n")
    expect_no_stderr(empty_run, "CFG-01 empty")
    assert_human_contains(empty_run, ["No changes made."], "CFG-01 empty")
    assert_requests(empty_run, [("GET", ENROLLMENTS_PATH)], "CFG-01 empty", cookies=cookies)
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-01 empty selection modified the config file")

    install_routes(tc, routes)
    eof_run = run_config(tc, "setup", stdin="")
    expect_no_stderr(eof_run, "CFG-01 eof")
    assert_human_contains(eof_run, ["Cancelled."], "CFG-01 eof")
    assert_requests(eof_run, [("GET", ENROLLMENTS_PATH)], "CFG-01 eof", cookies=cookies)
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-01 EOF cancel modified the config file")

    install_routes(tc, routes)
    bad_run = run_config(tc, "setup", stdin="NO_SUCH_COURSE_SENTINEL\n")
    expect_exit(bad_run, 1, "CFG-01 unmatched")
    expect_no_stderr(bad_run, "CFG-01 unmatched")
    assert_human_contains(
        bad_run,
        ["Warning: selected course was not found, skipping.", "No valid courses selected."],
        "CFG-01 unmatched",
        exit_code=1,
    )
    _assert_secret_absent(bad_run, "NO_SUCH_COURSE_SENTINEL", "CFG-01 unmatched")
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-01 unmatched selection modified the config file")

    # The Python CLI has no --json here. lh puts the dialogue on stderr and one
    # JSON document on stdout.
    if tc.is_native:
        install_routes(tc, routes)
        json_run = run_config(tc, "setup", json_output=True, stdin="1002\nSem X\n")
        expect_exit(json_run, 0, "CFG-01 json")
        if json.loads(json_run.stdout).get("ok") is not True:
            raise AssertionError(f"CFG-01 json is not a success document: {json_run.stdout[:300]!r}")
        if "Select courses to track" not in json_run.stderr:
            raise AssertionError("CFG-01 json did not ask on stderr")
        saved = json.loads(config_path(tc).read_text(encoding="utf-8"))
        if "Sem X" not in json.dumps(saved):
            raise AssertionError("CFG-01 json did not save the selection")

    return {"scenarios": 5 if tc.is_native else 4}


@case("CFG-06", "interactive display hardening and deterministic name selection", "CFG-06")
def cfg_06_setup_hardening(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    items = [
        enrollment(1001, "password=ENROLL_SECRET\x1b[31m", "token=CODE_SECRET\x1b[31m"),
        enrollment(1002, "Data Structures", "CS203"),
    ]
    routes = {("GET", ENROLLMENTS_PATH): json_reply(enrollment_page(items))}
    install_routes(tc, routes)
    stored_secret = "password=STORED_SECRET"  # pragma: allowlist secret
    stored_control = "Sem IV\x1b[31m"
    write_course_config(
        tc,
        {
            "1001": {"name": stored_secret, "semester": stored_control},
        },
    )

    select_run = run_config(tc, "setup", stdin="data\nSem IX\n")
    expect_no_stderr(select_run, "CFG-06 select")
    assert_human_contains(
        select_run,
        [
            "Enrolled Courses (2)",
            "ID",
            "Name",
            "Code",
            "Tracked",
            "Unknown course",
            "Unknown code",
            "tracked",
            "Data Structures",
            "CS203",
            "Semester for Data Structures (1002):",
            "Updated tracking config: 1 course(s) updated.",
        ],
        "CFG-06 select",
    )
    for forbidden in (
        "ENROLL_SECRET",
        "CODE_SECRET",
        "STORED_SECRET",
        "\x1b",
        stored_control,
    ):
        if forbidden in select_run.stdout or forbidden in select_run.stderr:
            raise AssertionError("CFG-06 displayed an unsafe stored/enrollment label")
    assert_requests(select_run, [("GET", ENROLLMENTS_PATH)], "CFG-06 select", cookies=cookies)
    assert_no_secrets_in_result(select_run, secrets, "CFG-06 select")
    assert_config_saved(
        tc,
        {
            "1001": {"name": "", "semester": ""},
            "1002": {"name": "Data Structures", "semester": "Sem IX"},
        },
    )

    # Unmatched user input is never echoed.
    before = config_path(tc).read_bytes()
    write_course_config(tc, {"1001": {"name": stored_secret, "semester": stored_control}})
    before = config_path(tc).read_bytes()
    install_routes(tc, routes)
    input_secret = "password=SELECT_INPUT_SECRET"  # pragma: allowlist secret
    unmatched = run_config(tc, "setup", stdin=f"{input_secret}\n")
    expect_exit(unmatched, 1, "CFG-06 unmatched")
    expect_no_stderr(unmatched, "CFG-06 unmatched")
    assert_human_contains(
        unmatched,
        ["Warning: selected course was not found, skipping.", "No valid courses selected."],
        "CFG-06 unmatched",
        exit_code=1,
    )
    _assert_secret_absent(unmatched, input_secret, "CFG-06 unmatched")
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-06 unmatched selection modified config")

    return {"scenarios": 2}


# ---------------------------------------------------------------------------
# CFG-02: list tracked courses
# ---------------------------------------------------------------------------

@case("CFG-02", "config course list JSON/human, sanitization, malformed siblings and no mutation", "CFG-02")
def cfg_02_list(tc: TargetCase) -> dict[str, Any]:
    oversized_id = "9" * 5000
    local_secret = "password=LOCAL_SECRET"  # pragma: allowlist secret
    unsafe_semester = "Sem V\x1b[31m"
    write_course_config(
        tc,
        {
            "1002": {"name": "Linear Algebra", "semester": "Sem III"},
            "1001": {"name": "Intro to CS", "semester": ""},
            "1003": None,
            "not-an-id": {"name": "Ignored", "semester": "Ignored"},
            oversized_id: {"name": "must-not-appear", "semester": "bad"},
            "1004": {"name": local_secret, "semester": unsafe_semester},
            "9223372036854775808": {"name": "TooBig", "semester": "Big"},
            "9223372036854775807": {"name": "Max", "semester": "MaxSem"},
            " 001005 ": {"name": "Canonical", "semester": "Sem VI"},
        },
    )
    before = config_path(tc).read_bytes()
    expected_entries = [
        {"id": "1001", "name": "Intro to CS", "semester": ""},
        {"id": "1002", "name": "Linear Algebra", "semester": "Sem III"},
        {"id": "1004", "name": "Unknown course", "semester": ""},
        {"id": "1005", "name": "Canonical", "semester": "Sem VI"},
        {"id": "9223372036854775807", "name": "Max", "semester": "MaxSem"},
    ]

    json_run = run_config(tc, "list", json_output=True)
    expect_no_stderr(json_run, "CFG-02 json")
    assert_requests(json_run, [], "CFG-02 json")
    assert_json_doc_equals(tc, json_run, expected_entries, "CFG-02 json")
    if oversized_id in json_run.stdout or local_secret in json_run.stdout or "\x1b" in json_run.stdout:
        raise AssertionError("CFG-02 json leaked unsafe or oversized stored data")

    list_json_run = run_config(tc, "list", json_output=True, reference_list_flag=True)
    expect_no_stderr(list_json_run, "CFG-02 --list --json")
    assert_json_doc_equals(tc, list_json_run, expected_entries, "CFG-02 --list --json")
    assert_requests(list_json_run, [], "CFG-02 --list --json")

    human_run = run_config(tc, "list")
    expect_no_stderr(human_run, "CFG-02 human")
    assert_requests(human_run, [], "CFG-02 human")
    assert_human_contains(
        human_run,
        [
            "Tracked Courses (5)",
            "ID",
            "Name",
            "Semester",
            "1001",
            "Intro to CS",
            "Unmapped",
            "1002",
            "Linear Algebra",
            "Sem III",
            "1004",
            "Unknown course",
            "1005",
            "Canonical",
            "Sem VI",
            "9223372036854775807",
            "Max",
            "MaxSem",
        ],
        "CFG-02 human",
    )
    for forbidden in (oversized_id, "must-not-appear", local_secret, "\x1b", "TooBig", "Ignored"):
        if forbidden in human_run.stdout or forbidden in human_run.stderr:
            raise AssertionError("CFG-02 human leaked an unsafe or skipped entry")
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-02 list rewrote course-config.json")

    # Empty and malformed configs list as empty without fetching.
    missing_dir = tc.root / "missing-config-case"
    missing_dir.mkdir(mode=0o700)
    config_path(tc).unlink()
    missing_json = run_config(tc, "list", json_output=True)
    expect_no_stderr(missing_json, "CFG-02 missing json")
    assert_json_doc_equals(tc, missing_json, [], "CFG-02 missing json")
    missing_human = run_config(tc, "list")
    expect_no_stderr(missing_human, "CFG-02 missing human")
    assert_human_canonical_contains(
        missing_human,
        ["No courses tracked. Run: lighthouse config courses (without flags) to set up."],
        "CFG-02 missing human",
    )
    if config_path(tc).exists():
        raise AssertionError("CFG-02 list created course-config.json")

    for raw in ("NOT JSON{{{", "[]", json.dumps({"tracked_courses": []}), json.dumps({"tracked_courses": {}})):
        write_raw_config(tc, raw)
        malformed = run_config(tc, "list", json_output=True)
        expect_no_stderr(malformed, "CFG-02 malformed")
        assert_json_doc_equals(tc, malformed, [], "CFG-02 malformed")
        if config_path(tc).read_text(encoding="utf-8") != raw:
            raise AssertionError("CFG-02 list rewrote malformed config")

    return {"scenarios": 7}


# ---------------------------------------------------------------------------
# CFG-03: add tracked course
# ---------------------------------------------------------------------------

@case("CFG-03", "config course add by ID/name, semester labels, pagination and failures", "CFG-03")
def cfg_03_add(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)

    def enroll_route(request: Any) -> Any:
        if request.query == "page=2":
            return json_reply(
                enrollment_page(
                    [
                        enrollment(1002, "Algorithms", "CS202"),
                        enrollment(1001, "Duplicate Intro", "DUP"),
                        enrollment(1003, "password=NAME_SECRET\x1b[31m", "token=CODE_SECRET\n"),
                        enrollment(1004, "Twin Name", "A"),
                        enrollment(1005, "Twin Name", "B"),
                    ]
                )
            )
        return json_reply(
            enrollment_page(
                [
                    enrollment(1001, "Intro to CS", "CS101"),
                    enrollment(2000, "Lab Section", "SEC", type_code="Section"),
                    None,
                ],
                next_url=f"{ORIGIN}{ENROLLMENTS_PATH}?page=2",
            )
        )

    routes = {("GET", ENROLLMENTS_PATH): enroll_route}
    enrollment_requests = [
        ("GET", ENROLLMENTS_PATH),
        ("GET", f"{ENROLLMENTS_PATH}?page=2"),
    ]

    install_routes(tc, routes)
    add_human = run_config(tc, "add", course=" 1001 ", semester="Sem IV")
    expect_no_stderr(add_human, "CFG-03 id")
    assert_human_canonical_contains(
        add_human, ["Tracking Intro to CS (1001) -> Sem IV"], "CFG-03 id"
    )
    assert_requests(add_human, enrollment_requests, "CFG-03 id", cookies=cookies)
    assert_no_secrets_in_result(add_human, secrets, "CFG-03 id")
    assert_config_saved(tc, {"1001": {"name": "Intro to CS", "semester": "Sem IV"}})

    install_routes(tc, routes)
    add_name = run_config(tc, "add", course="  algorithms  ", semester="Sem V", json_output=True)
    expect_no_stderr(add_name, "CFG-03 name json")
    assert_json_doc_equals(
        tc,
        add_name,
        [
            {"id": "1001", "name": "Intro to CS", "semester": "Sem IV"},
            {"id": "1002", "name": "Algorithms", "semester": "Sem V"},
        ],
        "CFG-03 name json",
    )
    assert_requests(add_name, enrollment_requests, "CFG-03 name json", cookies=cookies)
    assert_config_saved(
        tc,
        {
            "1001": {"name": "Intro to CS", "semester": "Sem IV"},
            "1002": {"name": "Algorithms", "semester": "Sem V"},
        },
    )

    install_routes(tc, routes)
    twin = run_config(tc, "add", course="Twin Name")
    expect_no_stderr(twin, "CFG-03 duplicate name")
    assert_human_canonical_contains(twin, ["Tracking Twin Name (1004)"], "CFG-03 duplicate name")
    assert_requests(twin, enrollment_requests, "CFG-03 duplicate name", cookies=cookies)
    assert_config_saved(
        tc,
        {
            "1001": {"name": "Intro to CS", "semester": "Sem IV"},
            "1002": {"name": "Algorithms", "semester": "Sem V"},
            "1004": {"name": "Twin Name", "semester": ""},
        },
    )

    install_routes(tc, routes)
    unsafe = run_config(tc, "add", course="1003", semester="Sem VI", json_output=True)
    expect_no_stderr(unsafe, "CFG-03 unsafe label")
    assert_json_doc_equals(
        tc,
        unsafe,
        [
            {"id": "1001", "name": "Intro to CS", "semester": "Sem IV"},
            {"id": "1002", "name": "Algorithms", "semester": "Sem V"},
            {"id": "1003", "name": "Unknown course", "semester": "Sem VI"},
            {"id": "1004", "name": "Twin Name", "semester": ""},
        ],
        "CFG-03 unsafe label",
    )
    assert_requests(unsafe, enrollment_requests, "CFG-03 unsafe label", cookies=cookies)
    for forbidden in ("NAME_SECRET", "CODE_SECRET", "\x1b"):
        if forbidden in unsafe.stdout or forbidden in unsafe.stderr:
            raise AssertionError("CFG-03 leaked enrollment label")
    assert_no_secrets_in_result(unsafe, secrets, "CFG-03 unsafe label")
    assert_config_saved(
        tc,
        {
            "1001": {"name": "Intro to CS", "semester": "Sem IV"},
            "1002": {"name": "Algorithms", "semester": "Sem V"},
            "1003": {"name": "Unknown course", "semester": "Sem VI"},
            "1004": {"name": "Twin Name", "semester": ""},
        },
    )

    before = config_path(tc).read_bytes()
    install_routes(tc, routes)
    partial = run_config(tc, "add", course="Intro")
    expect_exit(partial, 1, "CFG-03 partial name")
    expect_stdout_empty(partial, "CFG-03 partial name")
    _assert_error_line(
        partial,
        "Error: Course not found in your enrollments. Run: lighthouse courses",
        "CFG-03 partial name",
    )
    assert_requests(partial, enrollment_requests, "CFG-03 partial name", cookies=cookies)
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-03 failed add modified config")

    selector_secret = "password=ADD_SELECTOR_SECRET"  # pragma: allowlist secret
    install_routes(tc, routes)
    missing_json = run_config(tc, "add", course=selector_secret, json_output=True)
    raw_doc, message = parse_failure(tc, missing_json, "CFG-03 not found json")
    if message != canonical_message(
        "Course not found in your enrollments. Run: lighthouse courses"
    ):
        raise AssertionError(f"CFG-03 not found message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-03 not found json")
    _assert_error_line(
        missing_json,
        "Error: Course not found in your enrollments. Run: lighthouse courses",
        "CFG-03 not found json",
    )
    _assert_secret_absent(missing_json, selector_secret, "CFG-03 not found json")
    assert_requests(missing_json, enrollment_requests, "CFG-03 not found json", cookies=cookies)
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-03 not-found add modified config")

    # Re-adding an existing ID updates its label and never duplicates it.
    install_routes(tc, routes)
    update = run_config(tc, "add", course="1001", semester="Sem VIII", json_output=True)
    expect_no_stderr(update, "CFG-03 update")
    assert_json_doc_equals(
        tc,
        update,
        [
            {"id": "1001", "name": "Intro to CS", "semester": "Sem VIII"},
            {"id": "1002", "name": "Algorithms", "semester": "Sem V"},
            {"id": "1003", "name": "Unknown course", "semester": "Sem VI"},
            {"id": "1004", "name": "Twin Name", "semester": ""},
        ],
        "CFG-03 update",
    )
    assert_requests(update, enrollment_requests, "CFG-03 update", cookies=cookies)
    assert_config_saved(
        tc,
        {
            "1001": {"name": "Intro to CS", "semester": "Sem VIII"},
            "1002": {"name": "Algorithms", "semester": "Sem V"},
            "1003": {"name": "Unknown course", "semester": "Sem VI"},
            "1004": {"name": "Twin Name", "semester": ""},
        },
    )
    assert_private_config(tc)

    return {"scenarios": 7}


# ---------------------------------------------------------------------------
# CFG-04: remove tracked course
# ---------------------------------------------------------------------------

@case("CFG-04", "config course remove canonical ID, safe messages and no enrollment fetch", "CFG-04")
def cfg_04_remove(tc: TargetCase) -> dict[str, Any]:
    unsafe_name = "password=STORED_SECRET"
    base_config = {
        "1001": {"name": "Intro to CS", "semester": "Sem IV"},
        "1002": {"name": unsafe_name, "semester": "Sem V"},
        "1003": {"name": "Data Structures", "semester": "Sem VI"},
    }
    write_course_config(tc, base_config)
    human = run_config(tc, "remove", course=" 001001 ")
    expect_no_stderr(human, "CFG-04 human")
    assert_human_canonical_contains(human, ["Stopped tracking Intro to CS (1001)"], "CFG-04 human")
    assert_requests(human, [], "CFG-04 human")
    for forbidden in (unsafe_name, "STORED_SECRET"):
        if forbidden in human.stdout or forbidden in human.stderr:
            raise AssertionError("CFG-04 human leaked a stored label")
    assert_config_saved(
        tc,
        {
            "1002": {"name": "", "semester": "Sem V"},
            "1003": {"name": "Data Structures", "semester": "Sem VI"},
        },
    )
    assert_private_config(tc)

    write_course_config(tc, base_config)
    json_run = run_config(tc, "remove", course="1002", json_output=True)
    expect_no_stderr(json_run, "CFG-04 json")
    assert_json_doc_equals(
        tc,
        json_run,
        [
            {"id": "1001", "name": "Intro to CS", "semester": "Sem IV"},
            {"id": "1003", "name": "Data Structures", "semester": "Sem VI"},
        ],
        "CFG-04 json",
    )
    assert_requests(json_run, [], "CFG-04 json")
    assert_config_saved(
        tc,
        {
            "1001": {"name": "Intro to CS", "semester": "Sem IV"},
            "1003": {"name": "Data Structures", "semester": "Sem VI"},
        },
    )

    # Removing a stored unsafe label uses the fixed fallback name.
    write_course_config(tc, {"1002": {"name": unsafe_name, "semester": "Sem V"}})
    unsafe_remove = run_config(tc, "remove", course="1002")
    expect_no_stderr(unsafe_remove, "CFG-04 unsafe name")
    assert_human_canonical_contains(
        unsafe_remove, ["Stopped tracking Unknown course (1002)"], "CFG-04 unsafe name"
    )
    for forbidden in (unsafe_name, "STORED_SECRET"):
        if forbidden in unsafe_remove.stdout or forbidden in unsafe_remove.stderr:
            raise AssertionError("CFG-04 unsafe removal leaked a stored label")
    assert_config_saved(tc, {})

    write_course_config(tc, {"1001": {"name": "Intro to CS", "semester": "Sem IV"}})
    before = config_path(tc).read_bytes()
    missing = run_config(tc, "remove", course="424242", json_output=True)
    raw_doc, message = parse_failure(tc, missing, "CFG-04 not tracked json")
    if message != "Course is not in your tracked courses.":
        raise AssertionError(f"CFG-04 not tracked message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-04 not tracked json")
    _assert_error_line(
        missing, "Error: Course is not in your tracked courses.", "CFG-04 not tracked json"
    )
    if "424242" in missing.stdout or "424242" in missing.stderr:
        raise AssertionError("CFG-04 not-tracked error echoed the course id")
    assert_requests(missing, [], "CFG-04 not tracked json")
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-04 failed remove modified config")

    for remove_value in ("not-a-number", "0", "-5", "../1001", "password=REMOVE_SECRET"):
        human_missing = run_config(tc, "remove", course=remove_value)
        expect_exit(human_missing, 1, "CFG-04 invalid remove")
        expect_stdout_empty(human_missing, "CFG-04 invalid remove")
        _assert_error_line(
            human_missing,
            "Error: Course is not in your tracked courses.",
            "CFG-04 invalid remove",
        )
        assert_requests(human_missing, [], "CFG-04 invalid remove")
        for forbidden in (remove_value, "REMOVE_SECRET"):
            if forbidden and forbidden in human_missing.stdout + human_missing.stderr:
                raise AssertionError("CFG-04 invalid remove echoed input")
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-04 invalid remove modified config")

    return {"scenarios": 6}


# ---------------------------------------------------------------------------
# CFG-05: reset tracked courses
# ---------------------------------------------------------------------------

@case("CFG-05", "config course reset clears only mapping and preserves local files", "CFG-05")
def cfg_05_reset(tc: TargetCase) -> dict[str, Any]:
    write_course_config(
        tc,
        {
            "1001": {"name": "Intro to CS", "semester": "Sem IV"},
            "1002": {"name": "Algorithms", "semester": "Sem V"},
        },
    )
    downloads = tc.cwd / "downloads" / "Intro-1001"
    downloads.mkdir(parents=True, mode=0o700)
    download_file = downloads / "file.txt"
    download_file.write_text("downloaded-content", encoding="utf-8")
    other_local = tc.cwd / "notes.txt"
    other_local.write_text("keep-me", encoding="utf-8")

    human = run_config(tc, "reset")
    expect_no_stderr(human, "CFG-05 human")
    assert_human_canonical_contains(human, ["Course tracking config cleared."], "CFG-05 human")
    assert_requests(human, [], "CFG-05 human")
    assert_config_saved(tc, {})
    if download_file.read_text(encoding="utf-8") != "downloaded-content":
        raise AssertionError("CFG-05 reset modified downloaded file")
    if other_local.read_text(encoding="utf-8") != "keep-me":
        raise AssertionError("CFG-05 reset modified unrelated local file")

    # JSON reset also preserves unrelated private files in the config dir.
    write_course_config(tc, {"1002": {"name": "Algorithms", "semester": "Sem V"}})
    keep = ensure_private_config_dir(tc) / "keep.json"
    keep.write_text("{}", encoding="utf-8")
    keep.chmod(0o600)
    json_run = run_config(tc, "reset", json_output=True)
    expect_no_stderr(json_run, "CFG-05 json")
    assert_json_doc_equals(tc, json_run, [], "CFG-05 json")
    assert_requests(json_run, [], "CFG-05 json")
    assert_config_saved(tc, {})
    assert_private_config(tc)
    if keep.read_text(encoding="utf-8") != "{}":
        raise AssertionError("CFG-05 JSON reset touched another config-dir file")

    # Missing config: reset still creates the private empty mapping.
    config_path(tc).unlink()
    missing_reset = run_config(tc, "reset", json_output=True)
    expect_no_stderr(missing_reset, "CFG-05 missing")
    assert_json_doc_equals(tc, missing_reset, [], "CFG-05 missing")
    assert_requests(missing_reset, [], "CFG-05 missing")
    assert_config_saved(tc, {})
    assert_private_config(tc)

    return {"scenarios": 3}


# ---------------------------------------------------------------------------
# CFG-07: persistence, sanitization, symlinks and private atomic save
# ---------------------------------------------------------------------------

@case("CFG-07", "config persistence load errors, symlink rejection and private atomic save", "CFG-07")
def cfg_07_persistence(tc: TargetCase) -> dict[str, Any]:
    # Malformed configs load as empty without rewriting the file.
    for raw in ("NOT JSON{{{", "[]", json.dumps({"tracked_courses": []})):
        write_raw_config(tc, raw)
        result = run_config(tc, "list", json_output=True)
        expect_no_stderr(result, "CFG-07 malformed")
        assert_json_doc_equals(tc, result, [], "CFG-07 malformed")
        assert_requests(result, [], "CFG-07 malformed")
        if config_path(tc).read_text(encoding="utf-8") != raw:
            raise AssertionError("CFG-07 load rewrote malformed file")

    write_course_config(
        tc,
        {
            " 001002 ": {"name": "  Valid   Name  ", "semester": " Sem V "},
            "1003": None,
            "not-an-id": {"name": "Ignored", "semester": "Ignored"},
            "1004": {"name": 5, "semester": []},
            "1005": {"name": "x" * 300, "semester": "y" * 300},
            "9223372036854775808": {"name": "TooBig", "semester": "Big"},
            "9223372036854775807": {"name": "Max", "semester": "MaxSem"},
        },
    )
    normalized = run_config(tc, "list", json_output=True)
    expect_no_stderr(normalized, "CFG-07 normalized")
    assert_json_doc_equals(
        tc,
        normalized,
        [
            {"id": "1002", "name": "Valid Name", "semester": "Sem V"},
            {"id": "1004", "name": "Unknown course", "semester": ""},
            {"id": "1005", "name": "Unknown course", "semester": ""},
            {"id": "9223372036854775807", "name": "Max", "semester": "MaxSem"},
        ],
        "CFG-07 normalized",
    )
    assert_requests(normalized, [], "CFG-07 normalized")

    # Symlinked config parent is rejected and nothing is read/written through it.
    outside = tc.root / "outside-config"
    outside.mkdir(mode=0o700)
    outside_file = outside / "course-config.json"
    outside_content = '{"tracked_courses": {"1001": {"name": "Outside", "semester": "Sem I"}}}'
    outside_file.write_text(outside_content, encoding="utf-8")
    outside_file.chmod(0o600)
    config_path(tc).unlink()
    ensure_private_config_dir(tc)
    for child in list(tc.config.iterdir()):
        if child.name != "course-config.json" and child.is_file():
            child.unlink()
    tc.config.rmdir()
    tc.config.symlink_to(outside, target_is_directory=True)
    parent_test = run_config(tc, "list", json_output=True)
    raw_doc, message = parse_failure(tc, parent_test, "CFG-07 symlink parent")
    if message != "Command failed.":
        raise AssertionError(f"CFG-07 symlink parent message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-07 symlink parent")
    _assert_error_line(parent_test, "Error: Command failed.", "CFG-07 symlink parent")
    assert_requests(parent_test, [], "CFG-07 symlink parent")
    if outside_file.read_text(encoding="utf-8") != outside_content:
        raise AssertionError("CFG-07 symlink parent test modified outside config")
    tc.config.unlink()

    # Symlinked config file itself is rejected for load and reset.
    ensure_private_config_dir(tc)
    target = tc.root / "outside-file.json"
    target.write_text(outside_content, encoding="utf-8")
    target.chmod(0o600)
    config_path(tc).symlink_to(target)
    for action in ("list", "reset"):
        symlink_test = run_config(tc, action, json_output=True)
        raw_doc, message = parse_failure(tc, symlink_test, f"CFG-07 symlink file {action}")
        if message != "Command failed.":
            raise AssertionError(f"CFG-07 symlink file {action} message mismatch: {message!r}")
        _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, f"CFG-07 symlink file {action}")
        _assert_error_line(symlink_test, "Error: Command failed.", f"CFG-07 symlink file {action}")
        assert_requests(symlink_test, [], f"CFG-07 symlink file {action}")
    if target.read_text(encoding="utf-8") != outside_content:
        raise AssertionError("CFG-07 symlink file test modified outside config")
    if not config_path(tc).is_symlink():
        raise AssertionError("CFG-07 reset replaced the symlink")
    config_path(tc).unlink()
    target.unlink()

    # Save creates a fresh private 0700 directory / 0600 atomic file.
    reset_run = run_config(tc, "reset")
    expect_no_stderr(reset_run, "CFG-07 fresh save")
    assert_human_canonical_contains(
        reset_run, ["Course tracking config cleared."], "CFG-07 fresh save"
    )
    assert_requests(reset_run, [], "CFG-07 fresh save")
    assert_config_saved(tc, {})
    assert_private_config(tc)

    return {"scenarios": 4}


# ---------------------------------------------------------------------------
# CFG-08: option/error handling and API failures
# ---------------------------------------------------------------------------

@case("CFG-08", "config local/API failure precedence, JSON contract and save failures", "CFG-08")
def cfg_08_errors(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    write_course_config(tc, {"1001": {"name": "Intro to CS", "semester": "Sem IV"}})

    # Local commands never touch enrollments.
    list_run = run_config(tc, "list")
    expect_no_stderr(list_run, "CFG-08 local list")
    assert_requests(list_run, [], "CFG-08 local list")
    remove_run = run_config(tc, "remove", course="1001")
    expect_no_stderr(remove_run, "CFG-08 local remove")
    assert_requests(remove_run, [], "CFG-08 local remove")
    write_course_config(tc, {"1001": {"name": "Intro to CS", "semester": "Sem IV"}})
    reset_run = run_config(tc, "reset", json_output=True)
    expect_no_stderr(reset_run, "CFG-08 local reset")
    assert_requests(reset_run, [], "CFG-08 local reset")

    # Add API failure: one failure document plus stderr error, no secrets.
    routes_503 = {("GET", ENROLLMENTS_PATH): json_reply({"Message": "down"}, status=503)}
    install_routes(tc, routes_503)
    add_json = run_config(tc, "add", course="1001", json_output=True)
    raw_doc, message = parse_failure(tc, add_json, "CFG-08 add 503 json")
    if message != "Remote server error (HTTP 503).":
        raise AssertionError(f"CFG-08 add 503 message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-08 add 503 json")
    _assert_error_line(add_json, "Error: Remote server error (HTTP 503).", "CFG-08 add 503 json")
    assert_requests(add_json, [("GET", ENROLLMENTS_PATH)], "CFG-08 add 503 json", cookies=cookies)
    assert_no_secrets_in_result(add_json, secrets, "CFG-08 add 503 json")

    install_routes(tc, routes_503)
    add_human = run_config(tc, "add", course="1001")
    expect_exit(add_human, 1, "CFG-08 add 503 human")
    expect_stdout_empty(add_human, "CFG-08 add 503 human")
    _assert_error_line(add_human, "Error: Remote server error (HTTP 503).", "CFG-08 add 503 human")
    assert_requests(add_human, [("GET", ENROLLMENTS_PATH)], "CFG-08 add 503 human", cookies=cookies)

    install_routes(tc, routes_503)
    setup_fail = run_config(tc, "setup")
    expect_exit(setup_fail, 1, "CFG-08 setup 503")
    expect_stdout_empty(setup_fail, "CFG-08 setup 503")
    _assert_error_line(setup_fail, "Error: Remote server error (HTTP 503).", "CFG-08 setup 503")
    assert_requests(setup_fail, [("GET", ENROLLMENTS_PATH)], "CFG-08 setup 503", cookies=cookies)

    # Invalid enrollment response shape becomes a safe network-category error.
    routes_bad_items = {("GET", ENROLLMENTS_PATH): json_reply({"Items": "not-a-list"})}
    install_routes(tc, routes_bad_items)
    bad_shape = run_config(tc, "add", course="1001", json_output=True)
    raw_doc, message = parse_failure(tc, bad_shape, "CFG-08 bad enrollment shape")
    if message != "Network error. Check your connection and try again.":
        raise AssertionError(f"CFG-08 bad shape message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-08 bad enrollment shape")
    _assert_error_line(
        bad_shape,
        "Error: Network error. Check your connection and try again.",
        "CFG-08 bad enrollment shape",
    )
    assert_requests(bad_shape, [("GET", ENROLLMENTS_PATH)], "CFG-08 bad enrollment shape", cookies=cookies)

    # Usage-error contract: JSON exit 1 with one safe document; human exit 2.
    usage_json = run_raw(
        tc,
        ["config", "courses", "--json", "--add"],
        ["config", "course", "add", "--json"],
    )
    parse_usage_failure(tc, usage_json, "CFG-08 usage json")
    _assert_error_line(
        usage_json,
        "Error: Invalid command arguments. See --help.",
        "CFG-08 usage json",
    )
    assert_requests(usage_json, [], "CFG-08 usage json")
    if "--add" in usage_json.stderr and "Invalid command arguments" not in usage_json.stderr:
        raise AssertionError("CFG-08 usage error exposed raw Click diagnostics")

    usage_human = run_raw(
        tc,
        ["config", "courses", "--add"],
        ["config", "course", "add"],
    )
    expect_exit(usage_human, 2, "CFG-08 usage human")
    expect_stdout_empty(usage_human, "CFG-08 usage human")
    assert_requests(usage_human, [], "CFG-08 usage human")

    # Save failure must not report success or leave temp files.
    ensure_private_config_dir(tc)
    config_path(tc).unlink()
    config_path(tc).mkdir(mode=0o700)
    save_fail = run_config(tc, "reset", json_output=True)
    raw_doc, message = parse_failure(tc, save_fail, "CFG-08 save fail reset")
    if message != "Command failed.":
        raise AssertionError(f"CFG-08 save fail reset message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-08 save fail reset")
    _assert_error_line(save_fail, "Error: Command failed.", "CFG-08 save fail reset")
    assert_requests(save_fail, [], "CFG-08 save fail reset")
    leftovers = [child.name for child in tc.config.iterdir() if child.name.endswith(".tmp")]
    if leftovers:
        raise AssertionError(f"CFG-08 save failure left temp files: {leftovers!r}")

    routes_ok = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(1001, "Intro to CS", "CS101")])
        )
    }
    install_routes(tc, routes_ok)
    add_save_fail = run_config(tc, "add", course="1001", json_output=True)
    raw_doc, message = parse_failure(tc, add_save_fail, "CFG-08 save fail add")
    if message != "Command failed.":
        raise AssertionError(f"CFG-08 save fail add message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-08 save fail add")
    _assert_error_line(add_save_fail, "Error: Command failed.", "CFG-08 save fail add")
    assert_requests(
        add_save_fail,
        [("GET", ENROLLMENTS_PATH)],
        "CFG-08 save fail add",
        cookies=cookies,
    )

    return {"scenarios": 9}


# ---------------------------------------------------------------------------
# CFG-09: semesters
# ---------------------------------------------------------------------------

@case("CFG-09", "semester list reference projection, requests, human table and failures", "CFG-09")
def cfg_09_semesters(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    sentinel = "SEMESTER_SECRET_SENTINEL"
    records = [
        {"OrgUnitId": 58272, "Name": "Sem IV", "Code": "0902_IV", "Unexpected": sentinel},
        {"OrgUnitId": "58273", "Name": "Sem V", "Code": "0902_V"},
        {"OrgUnitId": "bad", "Name": "Drop", "Code": "D"},
        None,
        {"OrgUnitId": 600, "Name": None, "Code": {"raw": sentinel}},
        {"OrgUnitId": 601, "Name": f"password={sentinel}", "Code": "\x1b[31mCODE"},
    ]
    expected = [
        {"OrgUnitId": 58272, "Name": "Sem IV", "Code": "0902_IV"},
        {"OrgUnitId": 58273, "Name": "Sem V", "Code": "0902_V"},
        {"OrgUnitId": 600, "Name": "", "Code": ""},
        {"OrgUnitId": 601, "Name": "", "Code": ""},
    ]
    routes = {("GET", SEMESTERS_PATH): json_reply(records)}
    install_routes(tc, routes)

    structured = run_semester_list(tc, json_output=True)
    expect_no_stderr(structured, "CFG-09 json")
    doc = parse_success(tc, structured, "CFG-09 json")
    if doc != expected:
        raise AssertionError(f"CFG-09 json projection mismatch: {doc!r}")
    assert_requests(structured, [("GET", SEMESTERS_PATH)], "CFG-09 json", cookies=cookies)
    assert_no_secrets_in_result(structured, secrets, "CFG-09 json")
    if sentinel in structured.stdout or "\x1b" in structured.stdout:
        raise AssertionError("CFG-09 json leaked an unsafe semester field")

    install_routes(tc, routes)
    human = run_semester_list(tc)
    expect_no_stderr(human, "CFG-09 human")
    assert_human_contains(
        human,
        ["Semesters", "ID", "Name", "Code", "58272", "Sem IV", "0902_IV", "58273", "Sem V", "0902_V", "600", "601"],
        "CFG-09 human",
    )
    assert_requests(human, [("GET", SEMESTERS_PATH)], "CFG-09 human", cookies=cookies)
    assert_no_secrets_in_result(human, secrets, "CFG-09 human")
    if sentinel in human.stdout or "\x1b" in human.stdout:
        raise AssertionError("CFG-09 human leaked an unsafe semester field")

    install_routes(tc, {("GET", SEMESTERS_PATH): json_reply([])})
    empty_json = run_semester_list(tc, json_output=True)
    expect_no_stderr(empty_json, "CFG-09 empty json")
    assert_json_doc_equals(tc, empty_json, [], "CFG-09 empty json")
    assert_requests(empty_json, [("GET", SEMESTERS_PATH)], "CFG-09 empty json", cookies=cookies)

    install_routes(tc, {("GET", SEMESTERS_PATH): json_reply([])})
    empty_human = run_semester_list(tc)
    expect_no_stderr(empty_human, "CFG-09 empty human")
    expect_exit(empty_human, 0, "CFG-09 empty human")
    assert_human_contains(empty_human, ["Semesters", "ID", "Name", "Code"], "CFG-09 empty human")

    expected_shape = "Semester response has an invalid shape."
    install_routes(tc, {("GET", SEMESTERS_PATH): json_reply({"Semesters": []})})
    bad_json = run_semester_list(tc, json_output=True)
    raw_doc, message = parse_failure(tc, bad_json, "CFG-09 bad shape json")
    if message != expected_shape:
        raise AssertionError(f"CFG-09 bad shape message mismatch: {message!r}")
    _assert_reference_payload_fields(
        tc, raw_doc, {"semesters": []}, "CFG-09 bad shape json"
    )
    _assert_error_line(bad_json, f"Error: {expected_shape}", "CFG-09 bad shape json")
    assert_requests(bad_json, [("GET", SEMESTERS_PATH)], "CFG-09 bad shape json", cookies=cookies)

    install_routes(tc, {("GET", SEMESTERS_PATH): json_reply({"Semesters": []})})
    bad_human = run_semester_list(tc)
    expect_exit(bad_human, 1, "CFG-09 bad shape human")
    expect_stdout_empty(bad_human, "CFG-09 bad shape human")
    _assert_error_line(bad_human, f"Error: {expected_shape}", "CFG-09 bad shape human")

    expected_503 = "Remote server error (HTTP 503)."
    install_routes(tc, {("GET", SEMESTERS_PATH): json_reply({"Message": "down"}, status=503)})
    failed_json = run_semester_list(tc, json_output=True)
    raw_doc, message = parse_failure(tc, failed_json, "CFG-09 503 json")
    if message != expected_503:
        raise AssertionError(f"CFG-09 503 message mismatch: {message!r}")
    _assert_reference_payload_fields(
        tc, raw_doc, {"semesters": []}, "CFG-09 503 json"
    )
    _assert_error_line(failed_json, f"Error: {expected_503}", "CFG-09 503 json")
    assert_no_secrets_in_result(failed_json, secrets, "CFG-09 503 json")

    return {"scenarios": 7}


# ---------------------------------------------------------------------------
# CFG-10: course list core projection
# ---------------------------------------------------------------------------

@case("CFG-10", "course list enrollment projection, active coercion, config state and failure", "CFG-10")
def cfg_10_course_list(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)

    def enroll_route(request: Any) -> Any:
        if request.query == "page=2":
            return json_reply(
                enrollment_page(
                    [
                        enrollment(1000, "Zero", "Z", active=0),
                        enrollment(1006, None, None, active=None),
                        enrollment(1002, "Duplicate", "DUP2", active=True),
                    ]
                )
            )
        return json_reply(
            enrollment_page(
                [
                    enrollment(1002, "Algorithms", "CS202", active="false"),
                    enrollment(1001, "Intro to CS", "CS101", include_access=False),
                    enrollment("1003", "Strings id", 42),
                    enrollment(0, "Zero", "Z"),
                    enrollment(1004, "Section", "SEC", type_code="Section"),
                    enrollment(
                        "1005",
                        "password=ENROLL_SECRET\x1b[31m",
                        "token=CODE_SECRET\n",
                        active="yes",
                    ),
                    "junk",
                    None,
                ],
                next_url=f"{ORIGIN}{ENROLLMENTS_PATH}?page=2",
            )
        )

    routes = {("GET", ENROLLMENTS_PATH): enroll_route}
    expected = [
        {
            "OrgUnitId": 1000,
            "Name": "Zero",
            "Code": "Z",
            "IsActive": False,
            "semester": "",
            "semester_source": "unmapped",
        },
        {
            "OrgUnitId": 1001,
            "Name": "Intro to CS",
            "Code": "CS101",
            "IsActive": True,
            "semester": "",
            "semester_source": "unmapped",
        },
        {
            "OrgUnitId": 1002,
            "Name": "Algorithms",
            "Code": "CS202",
            "IsActive": False,
            "semester": "Sem IV",
            "semester_source": "config",
        },
        {
            "OrgUnitId": 1003,
            "Name": "Strings id",
            "Code": "",
            "IsActive": True,
            "semester": "",
            "semester_source": "unmapped",
        },
        {
            "OrgUnitId": 1005,
            "Name": "",
            "Code": "",
            "IsActive": True,
            "semester": "",
            "semester_source": "unmapped",
        },
        {
            "OrgUnitId": 1006,
            "Name": "",
            "Code": "",
            "IsActive": True,
            "semester": "Sem VI",
            "semester_source": "config",
        },
    ]
    write_course_config(
        tc,
        {
            "1002": {"name": "Algorithms", "semester": "Sem IV"},
            "1006": {"name": "Ghost", "semester": "Sem VI"},
            "9999": {"name": "Extra", "semester": "Sem X"},
        },
    )
    before = config_path(tc).read_bytes()
    install_routes(tc, routes)
    json_run = run_course_list(tc, json_output=True)
    expect_no_stderr(json_run, "CFG-10 json")
    assert_json_doc_equals(tc, json_run, expected, "CFG-10 json")
    assert_requests(
        json_run,
        [("GET", ENROLLMENTS_PATH), ("GET", f"{ENROLLMENTS_PATH}?page=2")],
        "CFG-10 json",
        cookies=cookies,
    )
    assert_no_secrets_in_result(json_run, secrets, "CFG-10 json")
    for forbidden in ("ENROLL_SECRET", "CODE_SECRET", "Section", "Duplicate", "\x1b"):
        if forbidden in json_run.stdout or forbidden in json_run.stderr:
            raise AssertionError(f"CFG-10 leaked filtered field {forbidden!r}")
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-10 course list rewrote config")

    install_routes(tc, routes)
    human = run_course_list(tc)
    expect_no_stderr(human, "CFG-10 human")
    assert_human_contains(
        human,
        [
            "Courses (6)",
            "ID",
            "Name",
            "Semester",
            "Active",
            "1000",
            "Zero",
            "Unmapped",
            "N",
            "1001",
            "Intro to CS",
            "Y",
            "1002",
            "Algorithms",
            "Sem IV",
            "1003",
            "Strings id",
            "1005",
            "1006",
            "Sem VI",
        ],
        "CFG-10 human",
    )
    assert_requests(
        human,
        [("GET", ENROLLMENTS_PATH), ("GET", f"{ENROLLMENTS_PATH}?page=2")],
        "CFG-10 human",
        cookies=cookies,
    )
    for forbidden in ("ENROLL_SECRET", "CODE_SECRET", "Section", "Duplicate", "\x1b"):
        if forbidden in human.stdout or forbidden in human.stderr:
            raise AssertionError(f"CFG-10 human leaked filtered field {forbidden!r}")
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-10 human course list rewrote config")

    # Enrollment projection failure never falls back to manage-courses.
    trap_routes = {
        ("GET", ENROLLMENTS_PATH): json_reply({"Message": "boom"}, status=500),
        ("GET", "/d2l/le/manageCourses/api/mycourses"): json_reply(
            {"Courses": [{"OrgUnitId": 9, "Name": "Wrong Source", "Code": "X"}]}
        ),
    }
    install_routes(tc, trap_routes)
    failure_json = run_course_list(tc, json_output=True)
    raw_doc, message = parse_failure(tc, failure_json, "CFG-10 failure json")
    if message != "Remote server error (HTTP 500).":
        raise AssertionError(f"CFG-10 failure message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-10 failure json")
    _assert_error_line(failure_json, "Error: Remote server error (HTTP 500).", "CFG-10 failure json")
    assert_requests(
        failure_json, [("GET", ENROLLMENTS_PATH)], "CFG-10 failure json", cookies=cookies
    )
    if "Wrong Source" in failure_json.stdout or "Wrong Source" in failure_json.stderr:
        raise AssertionError("CFG-10 fell back to the legacy course source")

    install_routes(tc, trap_routes)
    failure_human = run_course_list(tc)
    expect_exit(failure_human, 1, "CFG-10 failure human")
    expect_stdout_empty(failure_human, "CFG-10 failure human")
    _assert_error_line(failure_human, "Error: Remote server error (HTTP 500).", "CFG-10 failure human")
    assert_requests(
        failure_human, [("GET", ENROLLMENTS_PATH)], "CFG-10 failure human", cookies=cookies
    )

    # Permission failure checks whoami, keeps category and never falls back.
    permission_routes = {
        ("GET", ENROLLMENTS_PATH): json_reply({"Message": "no"}, status=403),
        ("GET", WHOAMI_PATH): json_reply({"Status": "ok"}),
    }
    install_routes(tc, permission_routes)
    permission = run_course_list(tc, json_output=True)
    raw_doc, message = parse_failure(tc, permission, "CFG-10 403")
    if message != "Permission denied (HTTP 403).":
        raise AssertionError(f"CFG-10 403 message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-10 403")
    _assert_error_line(permission, "Error: Permission denied (HTTP 403).", "CFG-10 403")
    assert_requests(
        permission,
        [("GET", ENROLLMENTS_PATH), ("GET", WHOAMI_PATH)],
        "CFG-10 403",
        cookies=cookies,
    )

    # Empty enrollment list.
    install_routes(tc, {("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([]))})
    empty_json = run_course_list(tc, json_output=True)
    expect_no_stderr(empty_json, "CFG-10 empty json")
    assert_json_doc_equals(tc, empty_json, [], "CFG-10 empty json")
    assert_requests(empty_json, [("GET", ENROLLMENTS_PATH)], "CFG-10 empty json", cookies=cookies)
    install_routes(tc, {("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([]))})
    empty_human = run_course_list(tc)
    expect_no_stderr(empty_human, "CFG-10 empty human")
    assert_human_contains(empty_human, ["Courses (0)", "ID", "Name", "Semester", "Active"], "CFG-10 empty human")

    return {"scenarios": 7}


# ---------------------------------------------------------------------------
# CFG-11: semester filter
# ---------------------------------------------------------------------------

@case("CFG-11", "course list semester filter mapping, sanitization and config requirement", "CFG-11")
def cfg_11_semester_filter(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    items = [
        enrollment(1001, "Course A", "A1"),
        enrollment(1002, "Course B", "B2"),
        enrollment(1003, "Course C", "C3"),
        enrollment(1004, "Course D", "D4"),
        enrollment(1005, "Course E", "E5"),
    ]
    routes = {("GET", ENROLLMENTS_PATH): json_reply(enrollment_page(items))}
    install_routes(tc, routes)
    write_course_config(
        tc,
        {
            "1001": {"name": "A", "semester": "Sem IV"},
            "1002": {"name": "B", "semester": "  sem iv  "},
            "1003": {"name": "C", "semester": "Sem V"},
            "1004": {"name": "D", "semester": "Sem IV\x1b[31m"},
            "9999": {"name": "Not enrolled", "semester": "Sem IV"},
        },
    )
    before = config_path(tc).read_bytes()
    expected = [
        {
            "OrgUnitId": 1001,
            "Name": "Course A",
            "Code": "A1",
            "IsActive": True,
            "semester": "Sem IV",
            "semester_source": "config",
        },
        {
            "OrgUnitId": 1002,
            "Name": "Course B",
            "Code": "B2",
            "IsActive": True,
            "semester": "sem iv",
            "semester_source": "config",
        },
    ]
    filtered = run_course_list(tc, semester=" SEM IV ", json_output=True)
    expect_no_stderr(filtered, "CFG-11 filtered json")
    assert_json_doc_equals(tc, filtered, expected, "CFG-11 filtered json")
    assert_requests(filtered, [("GET", ENROLLMENTS_PATH)], "CFG-11 filtered json", cookies=cookies)
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-11 semester filter rewrote config")
    if "D" in filtered.stdout and "Course D" in filtered.stdout:
        raise AssertionError("CFG-11 unsafe semester label matched the filter")
    assert_no_secrets_in_result(filtered, secrets, "CFG-11 filtered json")

    install_routes(tc, routes)
    filtered_human = run_course_list(tc, semester=" SEM IV ")
    expect_no_stderr(filtered_human, "CFG-11 filtered human")
    assert_human_contains(
        filtered_human,
        ["Courses (2)", "1001", "Course A", "Sem IV", "1002", "Course B", "sem iv"],
        "CFG-11 filtered human",
    )
    for forbidden in ("1003", "Course C", "1004", "Course D", "1005"):
        if forbidden in filtered_human.stdout:
            raise AssertionError(f"CFG-11 human included unfiltered row {forbidden!r}")

    # Combined --tracked --semester applies both projections.
    install_routes(tc, routes)
    combined = run_course_list(tc, semester="Sem V", tracked=True, json_output=True)
    expect_no_stderr(combined, "CFG-11 combined")
    assert_json_doc_equals(
        tc,
        combined,
        [
            {
                "OrgUnitId": 1003,
                "Name": "Course C",
                "Code": "C3",
                "IsActive": True,
                "semester": "Sem V",
                "semester_source": "config",
            }
        ],
        "CFG-11 combined",
    )
    assert_requests(combined, [("GET", ENROLLMENTS_PATH)], "CFG-11 combined", cookies=cookies)

    # Unmatched filter does not echo the selector or revealed raw message.
    sentinel = "password=SEM_SELECTOR_SECRET"
    expected_no_match = (
        "No tracked courses mapped to the requested semester. "
        "Run: lighthouse config courses"
    )
    install_routes(tc, routes)
    no_match = run_course_list(tc, semester=sentinel, json_output=True)
    raw_doc, message = parse_failure(tc, no_match, "CFG-11 no match json")
    if message != canonical_message(expected_no_match):
        raise AssertionError(f"CFG-11 no match message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-11 no match json")
    _assert_error_line(
        no_match, f"Error: {expected_no_match}", "CFG-11 no match json"
    )
    _assert_secret_absent(no_match, sentinel, "CFG-11 no match json")
    assert_requests(no_match, [("GET", ENROLLMENTS_PATH)], "CFG-11 no match json", cookies=cookies)
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-11 failed filter modified config")

    install_routes(tc, routes)
    no_match_human = run_course_list(tc, semester="no-such-semester-filter")
    expect_exit(no_match_human, 1, "CFG-11 no match human")
    expect_stdout_empty(no_match_human, "CFG-11 no match human")
    _assert_error_line(
        no_match_human, f"Error: {expected_no_match}", "CFG-11 no match human"
    )
    if "no-such-semester-filter" in no_match_human.stderr:
        raise AssertionError("CFG-11 human echoed unmatched semester filter")

    # Config is required for --semester; listing never creates it.
    config_path(tc).unlink()
    expected_no_config = "No course config found. Run: lighthouse config courses"
    install_routes(tc, routes)
    no_config = run_course_list(tc, semester="Sem IV", json_output=True)
    raw_doc, message = parse_failure(tc, no_config, "CFG-11 no config json")
    if message != canonical_message(expected_no_config):
        raise AssertionError(f"CFG-11 no config message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-11 no config json")
    _assert_error_line(no_config, f"Error: {expected_no_config}", "CFG-11 no config json")
    assert_requests(no_config, [("GET", ENROLLMENTS_PATH)], "CFG-11 no config json", cookies=cookies)
    if config_path(tc).exists():
        raise AssertionError("CFG-11 --semester created a config file")

    # Empty config object is also treated as no config.
    write_course_config(tc, {})
    install_routes(tc, routes)
    empty_config = run_course_list(tc, semester="Sem IV")
    expect_exit(empty_config, 1, "CFG-11 empty config")
    expect_stdout_empty(empty_config, "CFG-11 empty config")
    _assert_error_line(empty_config, f"Error: {expected_no_config}", "CFG-11 empty config")
    assert_requests(empty_config, [("GET", ENROLLMENTS_PATH)], "CFG-11 empty config", cookies=cookies)

    # Blank --semester is falsy and does not require config.
    config_path(tc).unlink()
    install_routes(tc, routes)
    blank_filter = run_course_list(tc, semester="", json_output=True)
    expect_no_stderr(blank_filter, "CFG-11 blank filter")
    blank_doc = parse_success(tc, blank_filter, "CFG-11 blank filter")
    if [entry["OrgUnitId"] for entry in blank_doc] != [1001, 1002, 1003, 1004, 1005]:
        raise AssertionError(f"CFG-11 blank filter did not list all courses: {blank_doc!r}")
    if any(entry["semester"] != "" or entry["semester_source"] != "unmapped" for entry in blank_doc):
        raise AssertionError("CFG-11 blank filter invented semester mappings")
    assert_requests(blank_filter, [("GET", ENROLLMENTS_PATH)], "CFG-11 blank filter", cookies=cookies)
    if config_path(tc).exists():
        raise AssertionError("CFG-11 blank filter created config")

    return {"scenarios": 8}


# ---------------------------------------------------------------------------
# CFG-12: tracked filter
# ---------------------------------------------------------------------------

@case("CFG-12", "course list tracked filter, sanitization, deterministic order and no-config failure", "CFG-12")
def cfg_12_tracked(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    items = [
        enrollment(1001, "Course A", "A1"),
        enrollment(1002, "Course B", "B2"),
        enrollment(1003, "Course C", "C3"),
        enrollment(1004, "Course D", "D4"),
    ]
    routes = {("GET", ENROLLMENTS_PATH): json_reply(enrollment_page(items))}
    install_routes(tc, routes)
    write_course_config(
        tc,
        {
            "1002": {"name": "Tracked B", "semester": "Sem III"},
            "1003": {"name": "password=TRACKED_SECRET", "semester": "Sem IV\x1b[31m"},
            "9999": {"name": "Ghost", "semester": "Sem III"},
        },
    )
    before = config_path(tc).read_bytes()
    expected = [
        {
            "OrgUnitId": 1002,
            "Name": "Course B",
            "Code": "B2",
            "IsActive": True,
            "semester": "Sem III",
            "semester_source": "config",
        },
        {
            "OrgUnitId": 1003,
            "Name": "Course C",
            "Code": "C3",
            "IsActive": True,
            "semester": "",
            "semester_source": "unmapped",
        },
    ]
    tracked_json = run_course_list(tc, tracked=True, json_output=True)
    expect_no_stderr(tracked_json, "CFG-12 tracked json")
    assert_json_doc_equals(tc, tracked_json, expected, "CFG-12 tracked json")
    assert_requests(tracked_json, [("GET", ENROLLMENTS_PATH)], "CFG-12 tracked json", cookies=cookies)
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-12 --tracked rewrote config")
    for forbidden in ("TRACKED_SECRET", "\x1b", "Ghost"):
        if forbidden in tracked_json.stdout or forbidden in tracked_json.stderr:
            raise AssertionError("CFG-12 leaked stored config label")
    assert_no_secrets_in_result(tracked_json, secrets, "CFG-12 tracked json")

    install_routes(tc, routes)
    tracked_human = run_course_list(tc, tracked=True)
    expect_no_stderr(tracked_human, "CFG-12 tracked human")
    assert_human_contains(
        tracked_human,
        ["Courses (2)", "1002", "Course B", "Sem III", "1003", "Course C", "Unmapped", "Y"],
        "CFG-12 tracked human",
    )
    for forbidden in ("1001", "Course A", "1004", "Course D", "9999", "Ghost"):
        if forbidden in tracked_human.stdout:
            raise AssertionError(f"CFG-12 tracked human included untracked course {forbidden!r}")

    install_routes(tc, routes)
    tracked_semester = run_course_list(tc, tracked=True, semester="Sem III", json_output=True)
    expect_no_stderr(tracked_semester, "CFG-12 tracked+semester")
    assert_json_doc_equals(tc, tracked_semester, [expected[0]], "CFG-12 tracked+semester")
    assert_requests(tracked_semester, [("GET", ENROLLMENTS_PATH)], "CFG-12 tracked+semester", cookies=cookies)

    # No config: tracked fails closed after fetching enrollments.
    config_path(tc).unlink()
    expected_no_config = "No course config found. Run: lighthouse config courses"
    install_routes(tc, routes)
    no_config_json = run_course_list(tc, tracked=True, json_output=True)
    raw_doc, message = parse_failure(tc, no_config_json, "CFG-12 no config json")
    if message != canonical_message(expected_no_config):
        raise AssertionError(f"CFG-12 no config message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-12 no config json")
    _assert_error_line(no_config_json, f"Error: {expected_no_config}", "CFG-12 no config json")
    assert_requests(
        no_config_json, [("GET", ENROLLMENTS_PATH)], "CFG-12 no config json", cookies=cookies
    )
    if config_path(tc).exists():
        raise AssertionError("CFG-12 --tracked created config")

    install_routes(tc, routes)
    no_config_human = run_course_list(tc, tracked=True)
    expect_exit(no_config_human, 1, "CFG-12 no config human")
    expect_stdout_empty(no_config_human, "CFG-12 no config human")
    _assert_error_line(no_config_human, f"Error: {expected_no_config}", "CFG-12 no config human")
    assert_requests(
        no_config_human, [("GET", ENROLLMENTS_PATH)], "CFG-12 no config human", cookies=cookies
    )

    # Valid nonempty config with an empty enrollment roster succeeds quietly.
    write_course_config(tc, {"9999": {"name": "Ghost", "semester": "Sem III"}})
    install_routes(tc, {("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([]))})
    empty_roster = run_course_list(tc, tracked=True, json_output=True)
    expect_no_stderr(empty_roster, "CFG-12 empty roster")
    assert_json_doc_equals(tc, empty_roster, [], "CFG-12 empty roster")
    assert_requests(empty_roster, [("GET", ENROLLMENTS_PATH)], "CFG-12 empty roster", cookies=cookies)

    return {"scenarios": 6}


# ---------------------------------------------------------------------------
# CFG-13: shared course selector
# ---------------------------------------------------------------------------

@case("CFG-13", "shared read/config course selector resolution, failures and no echo", "CFG-13")
def cfg_13_selectors(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    items = [
        enrollment(1001, "Intro to CS", "CS101"),
        enrollment(1002, "Intro to Data Science", "DSCI"),
        enrollment(1003, "Algorithms", "CS202"),
        enrollment(1004, "password=ENROLL_SECRET\x1b[31m", "CS999"),
        enrollment(1003, "Algorithms Duplicate", "DUP"),
    ]

    def grade_routes(course_id: int) -> None:
        routes[("GET", grade_schema_path(course_id))] = json_reply([])
        routes[("GET", grade_values_path(course_id))] = json_reply({"Objects": []})

    routes: dict[tuple[str, str], Any] = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page(items)),
        ("GET", "/d2l/le/manageCourses/api/mycourses"): json_reply(
            {"Courses": [{"OrgUnitId": 9, "Name": "Wrong Source", "Code": "X"}]}
        ),
    }
    for cid in (1001, 1002, 1003, 1004):
        grade_routes(cid)

    # Positive numeric selector returns immediately without catalog lookup.
    install_routes(tc, routes)
    numeric = run_grade_list(tc, " 1001 ", json_output=True)
    expect_no_stderr(numeric, "CFG-13 numeric")
    assert_json_doc_equals(tc, numeric, {"course_id": 1001, "grades": []}, "CFG-13 numeric")
    assert_requests(
        numeric,
        [("GET", grade_schema_path(1001)), ("GET", grade_values_path(1001))],
        "CFG-13 numeric",
        cookies=cookies,
    )

    # Unique case-insensitive name substring resolves through enrollments only.
    install_routes(tc, routes)
    by_name = run_grade_list(tc, "ALGO", json_output=True)
    expect_no_stderr(by_name, "CFG-13 name")
    assert_json_doc_equals(tc, by_name, {"course_id": 1003, "grades": []}, "CFG-13 name")
    assert_requests(
        by_name,
        [
            ("GET", ENROLLMENTS_PATH),
            ("GET", grade_schema_path(1003)),
            ("GET", grade_values_path(1003)),
        ],
        "CFG-13 name",
        cookies=cookies,
    )

    # Blank selector fails before any enrollment lookup; its local message keeps
    # the allowlisted recovery hint but not the raw validation sentence.
    expected_not_found = "Course not found. Run: lighthouse courses"
    expected_blank = "Command failed. Run: lighthouse courses"
    install_routes(tc, routes)
    blank = run_grade_list(tc, "   ", json_output=True)
    raw_doc, message = parse_failure(tc, blank, "CFG-13 blank")
    if message != canonical_message(expected_blank):
        raise AssertionError(f"CFG-13 blank message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"course_id": None, "grades": []}, "CFG-13 blank")
    if canonical_message(
        f"Warning: course None failed: {expected_blank}"
    ) not in canonical_message(blank.stderr):
        raise AssertionError(f"CFG-13 blank stderr mismatch: {blank.stderr!r}")
    assert_requests(blank, [], "CFG-13 blank", cookies=cookies)

    # Ambiguous match does not leak names or selector.
    install_routes(tc, routes)
    ambiguous = run_grade_list(tc, "intro", json_output=True)
    raw_doc, message = parse_failure(tc, ambiguous, "CFG-13 ambiguous")
    expected_ambiguous = "Ambiguous course match. Use a numeric OrgUnitId for an exact match."
    if message != expected_ambiguous:
        raise AssertionError(f"CFG-13 ambiguous message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"course_id": None, "grades": []}, "CFG-13 ambiguous")
    for forbidden in ("Intro to CS", "Intro to Data Science", "Multiple courses found", "intro"):
        if forbidden in ambiguous.stdout or forbidden in ambiguous.stderr:
            raise AssertionError(f"CFG-13 ambiguous leaked {forbidden!r}")
    assert_requests(ambiguous, [("GET", ENROLLMENTS_PATH)], "CFG-13 ambiguous", cookies=cookies)

    # Not-found selector secret is never echoed (JSON and human).
    selector_secret = "password=SELECTOR_SECRET"  # pragma: allowlist secret
    install_routes(tc, routes)
    not_found = run_grade_list(tc, selector_secret, json_output=True)
    raw_doc, message = parse_failure(tc, not_found, "CFG-13 not found json")
    if message != canonical_message(expected_not_found):
        raise AssertionError(f"CFG-13 not found message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"course_id": None, "grades": []}, "CFG-13 not found json")
    _assert_secret_absent(not_found, selector_secret, "CFG-13 not found json")
    assert_requests(not_found, [("GET", ENROLLMENTS_PATH)], "CFG-13 not found json", cookies=cookies)

    install_routes(tc, routes)
    not_found_human = run_grade_list(tc, "missing-identifier")
    expect_exit(not_found_human, 1, "CFG-13 not found human")
    expect_stdout_empty(not_found_human, "CFG-13 not found human")
    _assert_error_line(
        not_found_human, f"Error: {expected_not_found}", "CFG-13 not found human"
    )
    if "missing-identifier" in not_found_human.stderr:
        raise AssertionError("CFG-13 human not-found echoed selector")
    assert_requests(not_found_human, [("GET", ENROLLMENTS_PATH)], "CFG-13 not found human", cookies=cookies)

    # Non-positive, decimal and path-like forms are name selectors, not IDs.
    # ``_course_identifier`` still converts numeric text such as "0" for the
    # error payload while rejection/not-found messages remain selector-free.
    for selector, expected_course_id in (("0", 0), ("12.5", None), ("../1001", None)):
        install_routes(tc, routes)
        invalid_form = run_grade_list(tc, selector, json_output=True)
        raw_doc, message = parse_failure(tc, invalid_form, f"CFG-13 invalid {selector}")
        if message != canonical_message(expected_not_found):
            raise AssertionError(f"CFG-13 invalid form message mismatch: {message!r}")
        _assert_reference_payload_fields(
            tc,
            raw_doc,
            {"course_id": expected_course_id, "grades": []},
            "CFG-13 invalid form",
        )
        assert_requests(invalid_form, [("GET", ENROLLMENTS_PATH)], "CFG-13 invalid form", cookies=cookies)
        if selector in ("12.5", "../1001") and (
            selector in invalid_form.stdout or selector in invalid_form.stderr
        ):
            raise AssertionError("CFG-13 invalid selector echoed input")

    # Config add exact trimmed case-insensitive name matches one catalog record.
    install_routes(tc, routes)
    add_exact = run_config(tc, "add", course="  intro to cs  ", semester="Sem I", json_output=True)
    expect_no_stderr(add_exact, "CFG-13 config add exact")
    assert_json_doc_equals(
        tc,
        add_exact,
        [{"id": "1001", "name": "Intro to CS", "semester": "Sem I"}],
        "CFG-13 config add exact",
    )
    assert_requests(add_exact, [("GET", ENROLLMENTS_PATH)], "CFG-13 config add exact", cookies=cookies)
    assert_config_saved(tc, {"1001": {"name": "Intro to CS", "semester": "Sem I"}})

    before = config_path(tc).read_bytes()
    install_routes(tc, routes)
    add_secret = run_config(tc, "add", course="password=CFG13_SELECTOR_SECRET", json_output=True)
    raw_doc, message = parse_failure(tc, add_secret, "CFG-13 config add secret")
    if message != canonical_message(
        "Course not found in your enrollments. Run: lighthouse courses"
    ):
        raise AssertionError(f"CFG-13 config add secret message mismatch: {message!r}")
    _assert_reference_payload_fields(tc, raw_doc, {"courses": []}, "CFG-13 config add secret")
    _assert_secret_absent(add_secret, "CFG13_SELECTOR_SECRET", "CFG-13 config add secret")
    assert_requests(add_secret, [("GET", ENROLLMENTS_PATH)], "CFG-13 config add secret", cookies=cookies)
    if config_path(tc).read_bytes() != before:
        raise AssertionError("CFG-13 failed config add modified config")
    assert_no_secrets_in_result(add_secret, secrets, "CFG-13 config add secret")

    return {"scenarios": 10}


def grade_schema_path(course_id: int | str) -> str:
    return f"/d2l/api/le/1.93/{course_id}/grades/"


def grade_values_path(course_id: int | str) -> str:
    return f"/d2l/api/le/1.93/{course_id}/grades/values/myGradeValues/"
