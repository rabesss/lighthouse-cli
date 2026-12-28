"""Reference comparison cases for CONTENT-01..CONTENT-02."""
from __future__ import annotations

from typing import Any

from .support import (
    ENROLLMENTS_PATH,
    WHOAMI_PATH,
    Case,
    TargetCase,
    assert_error_line,
    assert_failure_payload,
    assert_human_contains,
    assert_no_secrets_in_result,
    assert_requests,
    canonical_message,
    case_registry,
    enrollment,
    enrollment_page,
    expect_exit,
    expect_no_stderr,
    expect_stdout_empty,
    install_routes,
    json_reply,
    parse_failure,
    parse_success,
    run_content,
    seed_cookies,
)

CASES, case = case_registry()

API_LE = "/d2l/api/le/1.93"


def _toc_path(course_id: int | str) -> str:
    return f"{API_LE}/{course_id}/content/toc"


def _assert_reference_payload_fields(
    tc: TargetCase, raw_doc: Any, expected: dict[str, Any], label: str
) -> None:
    assert_failure_payload(tc, raw_doc, expected, label)


def _assert_absent(result: Any, forbidden: list[str], label: str) -> None:
    for token in forbidden:
        if token in result.stdout or token in result.stderr:
            raise AssertionError(f"{label}: leaked forbidden token {token!r}")


@case("CONTENT-01", "content show resolution, projection, human tree and failures", "CONTENT-01")
def content_01_main(tc: TargetCase) -> dict[str, Any]:
    # Missing cookies fail before any network request (isolated before seeding).
    install_routes(tc, {("GET", _toc_path(1001)): json_reply({"Modules": []})})
    session_json = run_content(tc, "1001", json_output=True)
    raw_doc, message = parse_failure(tc, session_json, "CONTENT-01 session json")
    if message != canonical_message("Session expired. Run: lighthouse auth login"):
        raise AssertionError(f"CONTENT-01 session message mismatch: {message!r}")
    _assert_reference_payload_fields(
        tc, raw_doc, {"course_id": 1001, "modules": []}, "CONTENT-01 session json"
    )
    assert_error_line(session_json, "Error: Session expired. Run: lighthouse auth login", "CONTENT-01 session json")
    assert_requests(session_json, [], "CONTENT-01 session json")

    install_routes(tc, {("GET", _toc_path(1001)): json_reply({"Modules": []})})
    session_human = run_content(tc, "1001")
    expect_exit(session_human, 1, "CONTENT-01 session human")
    expect_stdout_empty(session_human, "CONTENT-01 session human")
    assert_error_line(session_human, "Error: Session expired. Run: lighthouse auth login", "CONTENT-01 session human")
    assert_requests(session_human, [], "CONTENT-01 session human")

    cookies, secrets = seed_cookies(tc)
    course_items = [
        enrollment(1001, "Intro to CS", "CS101"),
        enrollment(1002, "Algorithms", "CS202"),
    ]
    toc = {
        "CourseId": 1001,
        "Modules": [
            {
                "ModuleId": 10,
                "Title": "Week 1",
                "Topics": [
                    {
                        "TopicId": 101,
                        "Title": "Lecture Notes",
                        "TypeIdentifier": "File",
                        "Url": "/content/file?x=1",
                    },
                    {
                        "TopicId": 102,
                        "Title": "Reading Link",
                        "TypeIdentifier": "Link",
                        "Url": "https://lighthouse.manipal.edu/reading",
                    },
                    {
                        "TopicId": 103,
                        "Title": "Slides",
                        "TypeIdentifier": "HTML",
                        "Url": None,
                    },
                    {
                        "TopicId": 104,
                        "Title": "Other",
                        "TypeIdentifier": "UnknownType",
                    },
                ],
                "Modules": [
                    {
                        "ModuleId": 11,
                        "Title": "Submodule",
                        "Topics": [
                            {
                                "TopicId": 105,
                                "Title": "Deep File",
                                "TypeIdentifier": "File",
                                "Url": "https://example.com/file.pdf",
                            }
                        ],
                        "Modules": [],
                    }
                ],
            },
            {"ModuleId": 12, "Title": "Empty Week", "Topics": [], "Modules": []},
        ],
    }
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page(course_items)),
        ("GET", _toc_path(1001)): json_reply(toc),
        ("GET", _toc_path(1002)): json_reply({"CourseId": 1002, "Modules": []}),
    }
    expected_doc = {
        "course_id": 1001,
        "modules": [
            {
                "ModuleId": 10,
                "Title": "Week 1",
                "Modules": [
                    {
                        "ModuleId": 11,
                        "Title": "Submodule",
                        "Modules": [],
                        "Topics": [
                            {
                                "TopicId": 105,
                                "Title": "Deep File",
                                "TypeIdentifier": "File",
                                "Url": "https://example.com/file.pdf",
                            }
                        ],
                    }
                ],
                "Topics": [
                    {
                        "TopicId": 101,
                        "Title": "Lecture Notes",
                        "TypeIdentifier": "File",
                        "Url": "/content/file?x=1",
                    },
                    {
                        "TopicId": 102,
                        "Title": "Reading Link",
                        "TypeIdentifier": "Link",
                        "Url": "https://lighthouse.manipal.edu/reading",
                    },
                    {
                        "TopicId": 103,
                        "Title": "Slides",
                        "TypeIdentifier": "HTML",
                        "Url": None,
                    },
                    {
                        "TopicId": 104,
                        "Title": "Other",
                        "TypeIdentifier": "UnknownType",
                        "Url": None,
                    },
                ],
            },
            {"ModuleId": 12, "Title": "Empty Week", "Modules": [], "Topics": []},
        ],
    }
    install_routes(tc, routes)
    structured = run_content(tc, "1001", json_output=True)
    expect_no_stderr(structured, "CONTENT-01 json")
    doc = parse_success(tc, structured, "CONTENT-01 json")
    if doc != expected_doc:
        raise AssertionError(f"CONTENT-01 JSON projection mismatch: {doc!r}")
    assert_requests(structured, [("GET", _toc_path(1001))], "CONTENT-01 json", cookies=cookies)
    assert_no_secrets_in_result(structured, secrets, "CONTENT-01 json")

    install_routes(tc, routes)
    human = run_content(tc, "1001")
    expect_no_stderr(human, "CONTENT-01 human")
    expected_lines = [
        "📁 Week 1",
        "  📁 Submodule",
        "    📄 Deep File  [id:105]",
        "  📄 Lecture Notes  [id:101]",
        "  🔗 Reading Link  [id:102]",
        "  📎 Slides  [id:103]",
        "  📎 Other  [id:104]",
        "📁 Empty Week",
    ]
    if human.stdout.splitlines() != expected_lines:
        raise AssertionError(f"CONTENT-01 human tree mismatch: {human.stdout!r}")
    assert_requests(human, [("GET", _toc_path(1001))], "CONTENT-01 human", cookies=cookies)
    assert_no_secrets_in_result(human, secrets, "CONTENT-01 human")

    # Name-substring resolution fetches enrollments once, then the TOC.
    install_routes(tc, routes)
    by_name = run_content(tc, "algo", json_output=True)
    expect_no_stderr(by_name, "CONTENT-01 name json")
    assert_json_doc = parse_success(tc, by_name, "CONTENT-01 name json")
    if assert_json_doc != {"course_id": 1002, "modules": []}:
        raise AssertionError(f"CONTENT-01 name JSON mismatch: {assert_json_doc!r}")
    assert_requests(
        by_name,
        [("GET", ENROLLMENTS_PATH), ("GET", _toc_path(1002))],
        "CONTENT-01 name json",
        cookies=cookies,
    )

    install_routes(tc, routes)
    by_name_human = run_content(tc, "algo")
    expect_no_stderr(by_name_human, "CONTENT-01 name human")
    if by_name_human.stdout != "No content found for this course.\n":
        raise AssertionError(f"CONTENT-01 empty human mismatch: {by_name_human.stdout!r}")
    assert_requests(
        by_name_human,
        [("GET", ENROLLMENTS_PATH), ("GET", _toc_path(1002))],
        "CONTENT-01 name human",
        cookies=cookies,
    )

    # Invalid TOC shape: resolved numeric course id survives in the payload.
    invalid_routes = {("GET", _toc_path(1001)): json_reply({"Modules": {"bad": []}})}
    install_routes(tc, invalid_routes)
    bad_json = run_content(tc, "1001", json_output=True)
    raw_doc, message = parse_failure(tc, bad_json, "CONTENT-01 bad shape json")
    if message != "Content response has an invalid shape.":
        raise AssertionError(f"CONTENT-01 bad shape message mismatch: {message!r}")
    _assert_reference_payload_fields(
        tc, raw_doc, {"course_id": 1001, "modules": []}, "CONTENT-01 bad shape json"
    )
    assert_error_line(bad_json, "Error: Content response has an invalid shape.", "CONTENT-01 bad shape json")
    assert_requests(bad_json, [("GET", _toc_path(1001))], "CONTENT-01 bad shape json", cookies=cookies)

    install_routes(tc, invalid_routes)
    bad_human = run_content(tc, "1001")
    expect_exit(bad_human, 1, "CONTENT-01 bad shape human")
    expect_stdout_empty(bad_human, "CONTENT-01 bad shape human")
    assert_error_line(bad_human, "Error: Content response has an invalid shape.", "CONTENT-01 bad shape human")

    # API failure: one JSON document, fixed remote status category.
    failed_routes = {("GET", _toc_path(1001)): json_reply({"Message": "boom"}, status=500)}
    install_routes(tc, failed_routes)
    failed = run_content(tc, "1001", json_output=True)
    raw_doc, message = parse_failure(tc, failed, "CONTENT-01 500")
    if message != "Remote server error (HTTP 500).":
        raise AssertionError(f"CONTENT-01 500 message mismatch: {message!r}")
    _assert_reference_payload_fields(
        tc, raw_doc, {"course_id": 1001, "modules": []}, "CONTENT-01 500"
    )
    assert_error_line(failed, "Error: Remote server error (HTTP 500).", "CONTENT-01 500")
    assert_requests(failed, [("GET", _toc_path(1001))], "CONTENT-01 500", cookies=cookies)
    assert_no_secrets_in_result(failed, secrets, "CONTENT-01 500")

    # Permission denial checks signed-in whoami and preserves the category.
    permission_routes = {
        ("GET", _toc_path(1001)): json_reply({"Message": "no"}, status=403),
        ("GET", WHOAMI_PATH): json_reply({"Status": "ok"}),
    }
    install_routes(tc, permission_routes)
    denied = run_content(tc, "1001", json_output=True)
    raw_doc, message = parse_failure(tc, denied, "CONTENT-01 403")
    if message != "Permission denied (HTTP 403).":
        raise AssertionError(f"CONTENT-01 403 message mismatch: {message!r}")
    _assert_reference_payload_fields(
        tc, raw_doc, {"course_id": 1001, "modules": []}, "CONTENT-01 403"
    )
    assert_error_line(denied, "Error: Permission denied (HTTP 403).", "CONTENT-01 403")
    assert_requests(
        denied,
        [("GET", _toc_path(1001)), ("GET", WHOAMI_PATH)],
        "CONTENT-01 403",
        cookies=cookies,
    )

    # Failed name selector is never echoed and does not hit the TOC endpoint.
    selector_secret = "password=CONTENT_SELECTOR_SECRET"  # pragma: allowlist secret
    install_routes(tc, routes)
    not_found = run_content(tc, selector_secret, json_output=True)
    raw_doc, message = parse_failure(tc, not_found, "CONTENT-01 not found json")
    if message != canonical_message("Course not found. Run: lighthouse courses"):
        raise AssertionError(f"CONTENT-01 not found message mismatch: {message!r}")
    _assert_reference_payload_fields(
        tc, raw_doc, {"course_id": None, "modules": []}, "CONTENT-01 not found json"
    )
    _assert_absent(not_found, [selector_secret], "CONTENT-01 not found json")
    assert_requests(not_found, [("GET", ENROLLMENTS_PATH)], "CONTENT-01 not found json", cookies=cookies)

    install_routes(tc, routes)
    not_found_human = run_content(tc, "missing-content-selector")
    expect_exit(not_found_human, 1, "CONTENT-01 not found human")
    expect_stdout_empty(not_found_human, "CONTENT-01 not found human")
    assert_error_line(
        not_found_human,
        "Error: Course not found. Run: lighthouse courses",
        "CONTENT-01 not found human",
    )
    if "missing-content-selector" in not_found_human.stderr:
        raise AssertionError("CONTENT-01 not found human echoed selector")
    assert_requests(
        not_found_human,
        [("GET", ENROLLMENTS_PATH)],
        "CONTENT-01 not found human",
        cookies=cookies,
    )

    return {"scenarios": 10}


@case("CONTENT-02", "content TOC sanitization, bounded depth/node counts and truncation markers", "CONTENT-02")
def content_02_bounds(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    sentinels = [
        "MODULE_SECRET",
        "TOPIC_SECRET",
        "TYPE_SECRET",
        "URL_SECRET",
        "ENC_SECRET",
        "CTX_SECRET",
        "CANARY_SECRET",
        "FRAG_SECRET",
        "URL_OBJECT_SECRET",
        "TITLE_SECRET",
        "https://user:pass@example.com",  # pragma: allowlist secret
    ]
    topics = [
        {"TopicId": 1, "Title": "Visible", "TypeIdentifier": "File", "Url": "/d2l/ok?x=1"},
        {
            "TopicId": "002",
            "Title": "password=TOPIC_SECRET",
            "TypeIdentifier": "token=TYPE_SECRET",
            "Url": "https://user:pass@example.com/x",
        },
        {"TopicId": 3, "Title": "bad\x1b[31m", "TypeIdentifier": "Link", "Url": "javascript:alert(1)"},
        {
            "TopicId": 4,
            "Title": "https://example.com/x?token=URL_SECRET",
            "TypeIdentifier": "Link",
            "Url": "https://example.com/x?token=URL_SECRET",
        },
        {
            "TopicId": 5,
            "Title": "Percent",
            "TypeIdentifier": "Link",
            "Url": "https://example.com/x?%74oken=ENC_SECRET",
        },
        {"TopicId": 6, "Title": "Ctx", "TypeIdentifier": "Link", "Url": "/x?sFT=CTX_SECRET"},
        {
            "TopicId": 7,
            "Title": "Canary",
            "TypeIdentifier": "Link",
            "Url": "/x?d2lSameSiteCanaryA=CANARY_SECRET",
        },
        {"TopicId": 8, "Title": "THost", "TypeIdentifier": "Link", "Url": "//evil.example/x"},
        {"TopicId": 9, "Title": "Data", "TypeIdentifier": "Link", "Url": "data:text/html,x"},
        {
            "TopicId": 10,
            "Title": "FragmentSecret",
            "TypeIdentifier": "Link",
            "Url": "https://example.com/x#token=FRAG_SECRET",
        },
        {
            "TopicId": 11,
            "Title": "Good",
            "TypeIdentifier": "Link",
            "Url": "https://example.com/path?a=1",
        },
        {"TopicId": 12, "Title": "Root", "TypeIdentifier": "File", "Url": "/foo/bar"},
        {
            "TopicId": 13,
            "Title": "Author",
            "TypeIdentifier": "File",
            "Url": "https://username@example.com/x",
        },
        {"TopicId": 14, "Title": "Nested", "TypeIdentifier": "Link", "Url": {"x": "URL_OBJECT_SECRET"}},
        {"TopicId": 15, "Title": "Multi   spaced", "TypeIdentifier": "Link"},
        {"TopicId": True, "Title": "Bad id", "TypeIdentifier": "File"},
        {"TopicId": 17, "Title": "x" * 600, "TypeIdentifier": "File"},
        {"TopicId": 18, "Title": "Plain Title", "TypeIdentifier": "T" * 80},
        {"TopicId": 19, "Title": 123, "TypeIdentifier": 42},
        None,
        "not-a-topic",
    ]
    toc_2001 = {
        "CourseId": 2001,
        "Modules": [
            "not-a-module",
            None,
            {
                "ModuleId": 20,
                "Title": "password=MODULE_SECRET\x1b[31m",
                "Topics": topics,
                "Modules": "not-list",
            },
            {"ModuleId": "21", "Title": "  Multi   spaced  ", "Topics": [], "Modules": []},
            {
                "ModuleId": True,
                "Title": {"nested": "TITLE_SECRET"},
                "Topics": [],
                "Modules": [],
            },
        ],
    }
    expected_2001 = {
        "course_id": 2001,
        "modules": [
            {
                "ModuleId": 20,
                "Title": "",
                "Modules": [],
                "Topics": [
                    {"TopicId": 1, "Title": "Visible", "TypeIdentifier": "File", "Url": "/d2l/ok?x=1"},
                    {"TopicId": 2, "Title": "", "TypeIdentifier": "", "Url": None},
                    {"TopicId": 3, "Title": "", "TypeIdentifier": "Link", "Url": None},
                    {"TopicId": 4, "Title": "", "TypeIdentifier": "Link", "Url": None},
                    {"TopicId": 5, "Title": "Percent", "TypeIdentifier": "Link", "Url": None},
                    {"TopicId": 6, "Title": "", "TypeIdentifier": "Link", "Url": None},
                    {"TopicId": 7, "Title": "Canary", "TypeIdentifier": "Link", "Url": None},
                    {"TopicId": 8, "Title": "THost", "TypeIdentifier": "Link", "Url": None},
                    {"TopicId": 9, "Title": "Data", "TypeIdentifier": "Link", "Url": None},
                    {"TopicId": 10, "Title": "FragmentSecret", "TypeIdentifier": "Link", "Url": None},
                    {
                        "TopicId": 11,
                        "Title": "Good",
                        "TypeIdentifier": "Link",
                        "Url": "https://example.com/path?a=1",
                    },
                    {"TopicId": 12, "Title": "Root", "TypeIdentifier": "File", "Url": "/foo/bar"},
                    {"TopicId": 13, "Title": "Author", "TypeIdentifier": "File", "Url": None},
                    {"TopicId": 14, "Title": "Nested", "TypeIdentifier": "Link", "Url": None},
                    {"TopicId": 15, "Title": "Multi spaced", "TypeIdentifier": "Link", "Url": None},
                    {"TopicId": None, "Title": "Bad id", "TypeIdentifier": "File", "Url": None},
                    {"TopicId": 17, "Title": "", "TypeIdentifier": "File", "Url": None},
                    {"TopicId": 18, "Title": "Plain Title", "TypeIdentifier": "", "Url": None},
                    {"TopicId": 19, "Title": "", "TypeIdentifier": "", "Url": None},
                ],
            },
            {"ModuleId": 21, "Title": "Multi spaced", "Modules": [], "Topics": []},
            {"ModuleId": None, "Title": "", "Modules": [], "Topics": []},
        ],
    }

    deep_root: dict[str, Any] = {
        "ModuleId": 1000,
        "Title": "Depth 0",
        "Topics": [],
        "Modules": [],
    }
    cursor = deep_root
    for depth in range(1, 36):
        child = {
            "ModuleId": 1000 + depth,
            "Title": f"Depth {depth}",
            "Topics": [],
            "Modules": [],
        }
        cursor["Modules"] = [child]
        cursor = child
    toc_2002 = {"CourseId": 2002, "Modules": [deep_root]}

    node_topics = [
        {"TopicId": index, "Title": f"T{index}", "TypeIdentifier": "File"}
        for index in range(1, 10_003)
    ]
    toc_2003 = {
        "CourseId": 2003,
        "Modules": [{"ModuleId": 3000, "Title": "Root", "Topics": node_topics, "Modules": []}],
    }
    routes = {
        ("GET", _toc_path(2001)): json_reply(toc_2001),
        ("GET", _toc_path(2002)): json_reply(toc_2002),
        ("GET", _toc_path(2003)): json_reply(toc_2003),
    }

    install_routes(tc, routes)
    sanitized = run_content(tc, "2001", json_output=True)
    expect_no_stderr(sanitized, "CONTENT-02 sanitize json")
    doc = parse_success(tc, sanitized, "CONTENT-02 sanitize json")
    if doc != expected_2001:
        raise AssertionError(f"CONTENT-02 sanitized projection mismatch: {doc!r}")
    assert_requests(sanitized, [("GET", _toc_path(2001))], "CONTENT-02 sanitize json", cookies=cookies)
    _assert_absent(sanitized, sentinels + ["\x1b"], "CONTENT-02 sanitize json")
    assert_no_secrets_in_result(sanitized, secrets, "CONTENT-02 sanitize json")

    install_routes(tc, routes)
    sanitized_human = run_content(tc, "2001")
    expect_no_stderr(sanitized_human, "CONTENT-02 sanitize human")
    assert_human_contains(
        sanitized_human,
        [
            "📁 ",
            "  📄 Visible  [id:1]",
            "  📎   [id:2]",
            "  🔗 Good  [id:11]",
            "  📄 Bad id  [id:None]",
            "  📎 Plain Title  [id:18]",
            "📁 Multi spaced",
        ],
        "CONTENT-02 sanitize human",
    )
    if "https://" in sanitized_human.stdout or "/d2l/ok" in sanitized_human.stdout:
        raise AssertionError("CONTENT-02 human printed topic URLs")
    _assert_absent(sanitized_human, sentinels + ["\x1b"], "CONTENT-02 sanitize human")

    # Depth bound: 33 nested modules (depth 0..32) then a truncation marker.
    install_routes(tc, routes)
    depth_json = run_content(tc, "2002", json_output=True)
    expect_no_stderr(depth_json, "CONTENT-02 depth json")
    depth_doc = parse_success(tc, depth_json, "CONTENT-02 depth json")
    if depth_doc.get("course_id") != 2002:
        raise AssertionError("CONTENT-02 depth payload lacks course id")
    depth_modules = depth_doc.get("modules")
    marker = {
        "ModuleId": None,
        "Title": "[content truncated]",
        "Modules": [],
        "Topics": [],
        "Type": "truncated",
    }
    for expected_depth in range(33):
        if not isinstance(depth_modules, list) or len(depth_modules) != 1:
            raise AssertionError(f"CONTENT-02 depth modules malformed at {expected_depth}")
        current = depth_modules[0]
        if current.get("ModuleId") != 1000 + expected_depth:
            raise AssertionError(f"CONTENT-02 depth id mismatch at {expected_depth}: {current!r}")
        if current.get("Title") != f"Depth {expected_depth}":
            raise AssertionError(f"CONTENT-02 depth title mismatch at {expected_depth}: {current!r}")
        if expected_depth < 32:
            depth_modules = current.get("Modules")
        else:
            if current.get("Modules") != [marker]:
                raise AssertionError(f"CONTENT-02 depth truncation marker mismatch: {current!r}")
    if "Depth 33" in depth_json.stdout:
        raise AssertionError("CONTENT-02 depth JSON included a node below the depth cap")
    assert_requests(depth_json, [("GET", _toc_path(2002))], "CONTENT-02 depth json", cookies=cookies)

    install_routes(tc, routes)
    depth_human = run_content(tc, "2002")
    expect_no_stderr(depth_human, "CONTENT-02 depth human")
    depth_lines = depth_human.stdout.splitlines()
    if len(depth_lines) != 34:
        raise AssertionError(f"CONTENT-02 depth human line count mismatch: {len(depth_lines)}")
    if depth_lines[0] != "📁 Depth 0" or depth_lines[32] != f"{'  ' * 32}📁 Depth 32":
        raise AssertionError("CONTENT-02 depth human module ordering mismatch")
    if depth_lines[33] != f"{'  ' * 33}… [content truncated]":
        raise AssertionError(f"CONTENT-02 depth human marker mismatch: {depth_lines[33]!r}")
    if "Depth 33" in depth_human.stdout:
        raise AssertionError("CONTENT-02 depth human included a node below the depth cap")

    # Node bound: 10,000-node cap plus a topic truncation marker at the end.
    install_routes(tc, routes)
    node_json = run_content(tc, "2003", json_output=True)
    expect_no_stderr(node_json, "CONTENT-02 node json")
    node_doc = parse_success(tc, node_json, "CONTENT-02 node json")
    node_modules = node_doc.get("modules")
    if not isinstance(node_modules, list) or len(node_modules) != 1:
        raise AssertionError("CONTENT-02 node payload modules malformed")
    node_topics = node_modules[0].get("Topics")
    if not isinstance(node_topics, list) or len(node_topics) != 9_999:
        raise AssertionError(f"CONTENT-02 node topic count mismatch: {len(node_topics) if isinstance(node_topics, list) else None}")
    if node_topics[0] != {"TopicId": 1, "Title": "T1", "TypeIdentifier": "File", "Url": None}:
        raise AssertionError(f"CONTENT-02 first topic mismatch: {node_topics[0]!r}")
    if node_topics[-2].get("TopicId") != 9_998:
        raise AssertionError("CONTENT-02 node projection included a topic past the bound")
    expected_topic_marker = {
        "TopicId": None,
        "Title": "[content truncated]",
        "TypeIdentifier": "truncated",
        "Url": None,
        "Type": "truncated",
    }
    if node_topics[-1] != expected_topic_marker:
        raise AssertionError(f"CONTENT-02 node marker mismatch: {node_topics[-1]!r}")
    if "T9999" in node_json.stdout or "T10002" in node_json.stdout:
        raise AssertionError("CONTENT-02 node JSON included a topic past the cap")
    assert_requests(node_json, [("GET", _toc_path(2003))], "CONTENT-02 node json", cookies=cookies)

    install_routes(tc, routes)
    node_human = run_content(tc, "2003")
    expect_no_stderr(node_human, "CONTENT-02 node human")
    node_lines = node_human.stdout.splitlines()
    if len(node_lines) != 10_000:
        raise AssertionError(f"CONTENT-02 node human line count mismatch: {len(node_lines)}")
    if node_lines[0] != "📁 Root" or node_lines[-1] != "  … [content truncated]":
        raise AssertionError("CONTENT-02 node human truncation marker mismatch")
    if "T9999" in node_human.stdout or "T10002" in node_human.stdout:
        raise AssertionError("CONTENT-02 node human included a topic past the cap")

    return {"scenarios": 6}
