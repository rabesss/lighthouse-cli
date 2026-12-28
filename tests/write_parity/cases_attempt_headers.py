"""Two-sided learner start reload-header and Referer-chain checks (ATT-01)."""
from __future__ import annotations

from typing import Any

from read_parity.support import ORIGIN
from write_parity.cases_attempt import (
    QUIZ_DETAIL_PATH,
    SUMMARY_PATH,
    WHOAMI_PATH,
    _install_attempt_flow,
    _summary_page,
    start_argv,
)
from write_parity.support import (
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    parse_success,
    seed_cookies,
)

CASES, case = case_registry()

HEADER_NAMES = (
    "upgrade-insecure-requests",
    "cache-control",
    "referer",
    "origin",
)


def _snapshot(request: Any) -> dict[str, str]:
    return {
        name: request.headers.get(name, "")
        for name in HEADER_NAMES
    }


def _assert_page_headers(
    label: str,
    request: Any,
    *,
    referer: str,
    reload: bool,
    origin: str | None = None,
) -> None:
    snapshot = _snapshot(request)
    expected = {
        "upgrade-insecure-requests": "1",
        "cache-control": "max-age=0" if reload else "",
        "referer": referer,
        "origin": origin or "",
    }
    if snapshot != expected:
        raise AssertionError(
            f"{label}: header mismatch on {request.method} {request.path}: "
            f"{snapshot!r} != {expected!r}"
        )


@case(
    "ATT-01-attempt-start-reload-headers",
    "fresh learner start sends summary reload headers and the exact browser Referer chain",
    "ATT-01",
)
def att_01_attempt_start_reload_headers(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    paths = _install_attempt_flow(tc, _summary_page(), page=1, attempt_id=30)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    label = "reload-headers"
    data = parse_success(tc, result, label)
    if data.get("attempt_id") != 30 or data.get("page") != 1:
        raise AssertionError(f"{label}: unexpected start data: {data!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", paths["post"]),
            ("GET", paths["outer"]),
            ("GET", paths["inner"]),
            ("GET", paths["process"]),
            ("GET", paths["frame"]),
            ("GET", paths["timer"]),
            ("GET", paths["learner_page"]),
        ],
        label,
        cookies=cookies,
    )
    by_route = {
        ("GET", SUMMARY_PATH): result.requests[2],
        ("POST", paths["post"]): result.requests[3],
        ("GET", paths["outer"]): result.requests[4],
        ("GET", paths["inner"]): result.requests[5],
        ("GET", paths["process"]): result.requests[6],
        ("GET", paths["frame"]): result.requests[7],
        ("GET", paths["timer"]): result.requests[8],
        ("GET", paths["learner_page"]): result.requests[9],
    }
    _assert_page_headers(
        f"{label}-summary",
        by_route[("GET", SUMMARY_PATH)],
        referer="",
        reload=True,
    )
    _assert_page_headers(
        f"{label}-post",
        by_route[("POST", paths["post"])],
        referer=ORIGIN + SUMMARY_PATH,
        reload=True,
        origin=ORIGIN,
    )
    _assert_page_headers(
        f"{label}-outer",
        by_route[("GET", paths["outer"])],
        referer=ORIGIN + SUMMARY_PATH,
        reload=True,
    )
    _assert_page_headers(
        f"{label}-inner",
        by_route[("GET", paths["inner"])],
        referer=ORIGIN + paths["outer"],
        reload=False,
    )
    _assert_page_headers(
        f"{label}-process",
        by_route[("GET", paths["process"])],
        referer=ORIGIN + paths["inner"],
        reload=False,
    )
    _assert_page_headers(
        f"{label}-frame",
        by_route[("GET", paths["frame"])],
        referer=ORIGIN + paths["inner"],
        reload=False,
    )
    _assert_page_headers(
        f"{label}-timer",
        by_route[("GET", paths["timer"])],
        referer=ORIGIN + paths["frame"],
        reload=False,
    )
    _assert_page_headers(
        f"{label}-page",
        by_route[("GET", paths["learner_page"])],
        referer=ORIGIN + paths["frame"],
        reload=False,
    )
    assert_no_secrets_in_result(result, secrets, label)
    return {
        "headers": {
            f"{method} {target}": _snapshot(request)
            for (method, target), request in by_route.items()
        }
    }
