"""Focused learner attempt submit comparisons: finish, confirm, RPC and receipt."""
from __future__ import annotations

from typing import Any

from write_parity.attempt_command_support import (
    CONFIRM_GET,
    FINISH_POST,
    FINISHED,
    LISTING_GET,
    ORIGIN,
    RECEIPT,
    RECEIPT_GET,
    RPC_POST,
    WHOAMI_PATH,
    assert_no_secrets_in_result,
    assert_page_headers,
    assert_requests,
    assert_rpc_body,
    assert_save_fields,
    body,
    confirmation,
    listing,
    parse_success,
    questions,
    receipt_output,
    reply,
    start_active_attempt,
    status_argv,
    status_output,
    workflow_routes,
    write_argv,
)
from write_parity.cases_attempt import _attempt_frame_route, _page_route
from write_parity.support import case_registry

CASES, case = case_registry()


def _saved_page() -> bytes:
    return body(
        questions(
            sc=("o2",),
            ms=("o11", "o13"),
            fb=("four", "six"),
            saved=("True", "True", "True"),
        )
    )


@case(
    "ATT-20-submit-finish-confirm-rpc-receipt",
    "attempt submit finishes the page, confirms, posts the submission RPC and verifies the receipt",
    "ATT-20",
)
def att_20_submit_finish_confirm_rpc_receipt(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    cookies, secrets = start_active_attempt(tc, page)
    label = "submit-finish-confirm-rpc-receipt"
    page_path = _page_route(1, 30)
    frame = _attempt_frame_route(1, 30)
    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(),
        rpc_body=reply(),
        listing_body=listing(),
        receipt_body=RECEIPT,
    )
    result = tc.run(write_argv(tc, "submit"))
    data = parse_success(tc, result, label)
    expected = receipt_output()
    if data != expected:
        raise AssertionError(f"{label}: submit output mismatch: {data!r} != {expected!r}")
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:500]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", FINISH_POST),
            ("GET", CONFIRM_GET),
            ("POST", RPC_POST),
            ("GET", LISTING_GET),
            ("GET", RECEIPT_GET),
        ],
        label,
        cookies=cookies,
    )
    assert_page_headers(result.requests[1], f"{label}-read", referer=frame, reload=True)
    assert_save_fields(
        result.requests[2],
        f"{label}-finish",
        actionparam="5,1",
        values={
            "tAtom201_300": "o2",
            "tAtom202_300_o11": "1",
            "tAtom202_300_o13": "1",
            "tAtom203_300_601": "four",
            "tAtom203_300_602": "six",
        },
        absent=("tAtom202_300_o12",),
        referer=page_path,
        flags={"z_c": "3", "z_r101": "1", "z_r102": "1", "z_r103": "1", "z_r104": "0"},
    )
    assert_page_headers(
        result.requests[3],
        f"{label}-confirm",
        referer=FINISH_POST,
        reload=False,
    )
    rpc = result.requests[4]
    if rpc.headers.get("origin") != ORIGIN:
        raise AssertionError(f"{label}: RPC Origin mismatch: {rpc.headers.get('origin')!r}")
    if rpc.headers.get("referer") != ORIGIN + frame:
        raise AssertionError(f"{label}: RPC Referer mismatch: {rpc.headers.get('referer')!r}")
    assert_rpc_body(rpc, f"{label}-rpc")
    assert_page_headers(result.requests[5], f"{label}-listing", referer=None, reload=True)
    assert_page_headers(result.requests[6], f"{label}-receipt", referer=frame, reload=False)
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="submitted", page=1, operation=None):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests != []:
        raise AssertionError(f"{label}: status contacted the fixture")
    return {
        "submitted": True,
        "requests": 7,
        "receipt": expected,
        "saved_questions": [101, 102, 103],
    }
