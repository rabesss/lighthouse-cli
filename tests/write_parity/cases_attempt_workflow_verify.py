"""Focused learner attempt verify comparisons: receipt/list check and in-progress refusal."""
from __future__ import annotations

from typing import Any

from write_parity.attempt_command_support import (
    LISTING_GET,
    NOT_SUBMITTED_MESSAGE,
    RECEIPT,
    RECEIPT_GET,
    WHOAMI_PATH,
    assert_learner_failure,
    assert_no_secrets_in_result,
    assert_page_headers,
    assert_requests,
    body,
    listing,
    parse_success,
    questions,
    receipt_output,
    start_active_attempt,
    status_argv,
    status_output,
    verify_argv,
    workflow_routes,
)
from write_parity.cases_attempt import _attempt_frame_route
from write_parity.support import case_registry

CASES, case = case_registry()


def _page() -> bytes:
    return body(questions(sc=("o2",), saved=("True", "False", "False")))


@case(
    "ATT-20-verify-receipt-and-list",
    "attempt verify confirms the submitted attempt from the submissions list and receipt",
    "ATT-20",
)
def att_20_verify_receipt_and_list(tc: Any) -> dict[str, Any]:
    cookies, secrets = start_active_attempt(tc, _page())
    label = "verify-receipt-and-list"
    frame = _attempt_frame_route(1, 30)
    workflow_routes(tc, listing_body=listing(), receipt_body=RECEIPT)
    result = tc.run(verify_argv(tc))
    data = parse_success(tc, result, label)
    expected = receipt_output()
    if data != expected:
        raise AssertionError(f"{label}: verify output mismatch: {data!r} != {expected!r}")
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:500]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", LISTING_GET),
            ("GET", RECEIPT_GET),
        ],
        label,
        cookies=cookies,
    )
    assert_page_headers(result.requests[1], f"{label}-listing", referer=None, reload=True)
    assert_page_headers(result.requests[2], f"{label}-receipt", referer=frame, reload=True)
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{label}: verify sent a non-GET request")
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="submitted", page=1, operation=None):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests != []:
        raise AssertionError(f"{label}: status contacted the fixture")
    return {"submitted": True, "requests": 3, "receipt": expected}


@case(
    "ATT-22-verify-still-in-progress",
    "attempt verify reports an in-progress submissions row as not submitted without reading the receipt",
    "ATT-22",
)
def att_22_verify_still_in_progress(tc: Any) -> dict[str, Any]:
    cookies, secrets = start_active_attempt(tc, _page())
    label = "verify-still-in-progress"
    workflow_routes(tc, listing_body=listing(in_progress=True))
    result = tc.run(verify_argv(tc))
    assert_learner_failure(tc, result, label, NOT_SUBMITTED_MESSAGE)
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", LISTING_GET)],
        label,
        cookies=cookies,
    )
    assert_page_headers(result.requests[1], f"{label}-listing", referer=None, reload=True)
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{label}: verify sent a non-GET request")
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="active", page=1, operation=None):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    return {"requests": 2, "receipt_read": False, "cursor_active": True}
