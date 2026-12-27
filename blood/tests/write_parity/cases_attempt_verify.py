"""Differential cases for learner quiz attempt verification and timers (ATT-08, ATT-16)."""
from __future__ import annotations

import json
import time
from typing import Any

from auth_parity.harness import DEFAULT_PASSPHRASE, Reply, parse_json_document
from auth_parity.store_helpers import native_rewrite_artifact, reference_rewrite_secret
from read_parity.support import ORIGIN, expect_exit
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    ASSERT_PARITY_MESSAGE_MAPPING,
    CHECKPOINT_INVALID_MESSAGE,
    CHECKPOINT_UNREADABLE_MESSAGE,
    NO_KEY_MESSAGE,
    QUIZ_SETTINGS,
    START_NO_ID_MESSAGE,
    STORE_ERROR_MESSAGE,
    TAB_ID,
    WHOAMI_PATH,
    _assert_refusal,
    _assert_start_error,
    _assertion_label,
    _attempt_frame_route,
    _create_uncertain_start_cursor,
    _decrypt_cursor,
    _install_attempt_flow,
    _summary_page,
    _timer_header,
    _timer_route,
    start_argv,
)
from write_parity.cases_attempt_page import (
    NATIVE_ACCOUNT_FORBIDDEN,
    NATIVE_SESSION_EXPIRED,
    OTHER_ACCOUNT_MESSAGE,
    REFERENCE_ACCOUNT_FORBIDDEN,
    REFERENCE_SESSION_EXPIRED,
)
from write_parity.cases_attempt_timed import (
    CURSOR_NAME,
    TIME_UP_MESSAGE,
    _assert_stored_timer,
    _timer_frame,
)
from write_parity.support import (
    USAGE_MESSAGE,
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    parse_success,
    seed_cookies,
    stderr_error_line,
    text_reply,
    tree_state,
)

CASES, case = case_registry()

NOT_OPEN_MESSAGE = "No attempt of this quiz is open in the CLI. Run attempt start."
NOT_SUBMITTED_MESSAGE = (
    "This attempt is still in progress, so it has not been submitted. "
    "Run attempt start to continue it."
)
AWAITING_SUBMIT_MESSAGE = (
    "Time is up, and Brightspace has not submitted this attempt yet. "
    "Run attempt verify again in a minute."
)
UNKNOWN_MESSAGE = (
    "Quiz submission could not be verified. Check the quiz's submissions before retrying."
)
LISTING_ROUTE = "/d2l/lms/quizzing/user/quiz_submissions.d2l"
LISTING_PATH = f"{LISTING_ROUTE}?ou=10&qi=20"
RECEIPT_ROUTE = "/d2l/lms/quizzing/user/quiz_submissions_attempt.d2l"
RECEIPT_PATH = (
    f"{RECEIPT_ROUTE}?qi=20&ai=30&isInPopup=0&isTimeUp=0&isprv=0&dnb=0&cfql=0"
    "&cft=&fromQB=0&d2l_body_type=1&ou=10"
)
HEADING = "Your work has been saved and submitted"


def _verify_args(
    course: str = "10",
    quiz: str = "20",
    *,
    json_output: bool = True,
    extra: tuple[str, ...] = (),
) -> list[str]:
    argv = ["student", "attempt", "verify", course, quiz]
    if json_output:
        argv.append("--json")
    argv.extend(extra)
    return argv


def _listing_page(
    *,
    number: str = "Attempt 1",
    grade: str | None = "",
    row_extra: str = "",
    href: str | None = None,
    inside_row: bool = True,
    extra_row: str = "",
) -> str:
    if href is None:
        href = (
            "/d2l/lms/quizzing/user/quiz_submissions_attempt.d2l"
            "?qi=20&amp;ai=30&amp;ou=10"
        )
    grade_cell = "" if grade is None else f'<td class="d_gn">{grade}</td>'
    if inside_row:
        row = (
            f'<table><tr><td><a href="{href}">{number}</a></td>'
            f"{grade_cell}{row_extra}</tr></table>"
        )
    else:
        row = f'<p><a href="{href}">{number}</a></p>'
    return f"<html><body>{row}{extra_row}</body></html>"


def _receipt_page(heading: str = HEADING, extra: str = "") -> str:
    return f"<html><body><h2>{heading}</h2>{extra}</body></html>"


def _failure(
    tc: Any,
    result: Any,
    label: str,
    *,
    native_code: str,
    message: str,
    reference_message: str | None = None,
    classification: str = ASSERT_PARITY,
) -> None:
    _assert_start_error(
        tc,
        result,
        label,
        classification=classification,
        native_code=native_code,
        native_message=message,
        reference_message=message if reference_message is None else reference_message,
    )


def _assert_human_error(result: Any, label: str, message: str) -> None:
    expect_exit(result, 1, label)
    if result.stdout != "":
        raise AssertionError(f"{label}: expected empty human stdout, got {result.stdout[:500]!r}")
    if result.stderr.strip() != message:
        raise AssertionError(
            f"{label}: human stderr mismatch: {result.stderr[:500]!r} != {message!r}"
        )


def _install_verify_routes(
    tc: Any,
    *,
    identifier: int = 4242,
    listing: Any = None,
    receipt: Any = None,
    timer: Any = None,
    overrides: dict[tuple[str, str], Any] | None = None,
) -> None:
    routes: dict[tuple[str, str], Any] = {
        ("GET", WHOAMI_PATH): Reply.json(200, {"Identifier": identifier}),
    }
    if listing is not None:
        routes[("GET", LISTING_ROUTE)] = listing
    if receipt is not None:
        routes[("GET", RECEIPT_ROUTE)] = receipt
    if timer is not None:
        routes[("GET", _timer_route(30).split("?")[0])] = timer
    if overrides:
        routes.update(overrides)
    install_routes(tc, routes)


def _listing_reply(body: str) -> Any:
    return text_reply(body, content_type="text/html; charset=utf-8")


def _receipt_reply(body: str) -> Any:
    return text_reply(body, content_type="text/html; charset=utf-8")


def _setup_active(
    tc: Any,
    *,
    timed: bool = False,
    started_seconds: int | None = None,
    auto_submit: bool = True,
    time_exceeded: bool = False,
) -> tuple[Any, dict[str, str], dict[str, str]]:
    cookies, secrets = seed_cookies(tc)
    if timed:
        settings = {
            **QUIZ_SETTINGS,
            "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
        }
        if started_seconds is None:
            started_seconds = int(time.time()) - 5
        timer_header = _timer_frame(
            started_seconds=started_seconds,
            auto_submit=auto_submit,
            time_exceeded=time_exceeded,
        )
    else:
        settings = {**QUIZ_SETTINGS, "SubmissionTimeLimit": {"IsEnforced": False}}
        timer_header = None
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=settings,
        timer_header=timer_header,
    )
    started = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    parse_success(
        tc,
        started,
        _assertion_label(tc, "verify-start-setup", ASSERT_PARITY),
    )
    return tc.config / CURSOR_NAME, cookies, secrets


def _rewrite_cursor(tc: Any, path: Any, mutate: Any) -> None:
    if tc.is_native:
        native_rewrite_artifact(path, DEFAULT_PASSPHRASE, mutate)
    else:
        reference_rewrite_secret(path, DEFAULT_PASSPHRASE, mutate)


def _assert_doc_headers(
    result: Any,
    index: int,
    label: str,
    *,
    referer_path: str | None,
) -> None:
    request = result.requests[index]
    if request.headers.get("upgrade-insecure-requests") != "1":
        raise AssertionError(f"{label}: request {index} lacks Upgrade-Insecure-Requests")
    if request.headers.get("cache-control") != "max-age=0":
        raise AssertionError(
            f"{label}: request {index} lacks Cache-Control max-age=0: "
            f"{request.headers.get('cache-control')!r}"
        )
    expected = None if referer_path is None else ORIGIN + referer_path
    actual = request.headers.get("referer")
    if actual != expected:
        raise AssertionError(
            f"{label}: request {index} Referer mismatch: {actual!r} != {expected!r}"
        )


def _assert_submitted_data(data: Any, label: str, *, number: int, score: Any, out_of: Any, percent: Any) -> None:
    expected = {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "submitted": True,
        "attempt_number": number,
        "score": score,
        "out_of": out_of,
        "percent": percent,
    }
    if not isinstance(data, dict) or list(data) != list(expected):
        raise AssertionError(f"{label}: submitted result keys/order mismatch: {data!r}")
    if data != expected:
        raise AssertionError(f"{label}: submitted result mismatch: {data!r} != {expected!r}")


def _check_usage(tc: Any, result: Any, label: str, *, json_mode: bool) -> None:
    doc = parse_json_document(result.stdout) if json_mode else None
    if tc.is_native:
        if json_mode:
            expect_exit(result, 1, label)
            expected = {"ok": False, "error": {"code": "usage", "message": USAGE_MESSAGE}}
            if doc != expected:
                raise AssertionError(f"{label}: native usage JSON mismatch: {doc!r}")
        else:
            expect_exit(result, 2, label)
            if result.stdout != "":
                raise AssertionError(f"{label}: native usage wrote stdout")
    else:
        if json_mode:
            expect_exit(result, 1, label)
            if doc != {"error": USAGE_MESSAGE}:
                raise AssertionError(f"{label}: reference usage JSON mismatch: {doc!r}")
        else:
            expect_exit(result, 2, label)
            if result.stdout != "":
                raise AssertionError(f"{label}: reference usage wrote stdout")
    if USAGE_MESSAGE not in result.stderr:
        raise AssertionError(f"{label}: stderr missing usage sentence: {result.stderr[:300]!r}")
    if "Traceback" in result.stderr or "Traceback" in result.stdout:
        raise AssertionError(f"{label}: usage error leaked a traceback")


@case(
    "ATT-08-attempt-verify-cli-contract",
    "verify appears in attempt help, has specific leaf help and strict offline usage errors",
    "ATT-08",
)
def att_08_attempt_verify_cli_contract(tc: Any) -> dict[str, Any]:
    config_before = tree_state(tc.config)
    checks: list[str] = []

    def _clean(result: Any, label: str) -> None:
        if result.requests:
            raise AssertionError(f"{label}: contacted the fixture: {len(result.requests)}")
        if tree_state(tc.config) != config_before:
            raise AssertionError(f"{label}: config tree changed")

    parent = tc.run(["student", "attempt", "--help"])
    expect_exit(parent, 0, "parent-help")
    if parent.stderr != "":
        raise AssertionError(f"parent-help: unexpected stderr: {parent.stderr[:300]!r}")
    normalized_parent = " ".join(parent.stdout.split())
    for needle in (
        "Commands:",
        "start",
        "page",
        "verify",
        "forget",
        "status",
        "Check that the attempt was submitted",
    ):
        if needle not in parent.stdout and needle not in normalized_parent:
            raise AssertionError(f"parent-help: help lacks {needle!r}: {parent.stdout[:700]!r}")
    _clean(parent, "parent-help")
    checks.append("parent-help")

    help_result = tc.run(_verify_args(json_output=False, extra=("--help",)))
    expect_exit(help_result, 0, "verify-help")
    if help_result.stderr != "":
        raise AssertionError(f"verify-help: unexpected stderr: {help_result.stderr[:300]!r}")
    normalized_help = " ".join(help_result.stdout.split())
    for needle in (
        "Usage:",
        "student attempt verify",
        "COURSE_ID",
        "QUIZ_ID",
        "Check that the attempt was submitted, from its receipt and the submissions list.",
        "Settles a submission that could not be verified",
        "still in progress",
        "still waiting for Brightspace to submit it.",
        "Changes nothing on Brightspace.",
        "--json",
        "--help",
        "Show this message and exit.",
    ):
        if needle not in help_result.stdout and needle not in normalized_help:
            raise AssertionError(f"verify-help: help lacks {needle!r}: {help_result.stdout[:900]!r}")
    if tc.is_native and "Output this command's JSON result." not in normalized_help:
        raise AssertionError(f"verify-help: native help lacks --json description: {help_result.stdout!r}")
    for forbidden in ("--yes", "--dry-run", "--allow-real-graded-attempt", "--allow-unanswered"):
        if forbidden in help_result.stdout:
            raise AssertionError(f"verify-help: help unexpectedly lists {forbidden}")
    _clean(help_result, "verify-help")
    checks.append("verify-help")

    usage_cases = [
        ("missing-quiz-json", ["student", "attempt", "verify", "10", "--json"], True),
        ("missing-all-json", ["student", "attempt", "verify", "--json"], True),
        ("extra-positional-json", ["student", "attempt", "verify", "10", "20", "30", "40", "--json"], True),
        ("zero-course-json", _verify_args(course="0"), True),
        ("negative-course-json", _verify_args(course="-1"), True),
        ("alpha-course-json", _verify_args(course="abc"), True),
        ("overflow-quiz-json", _verify_args(quiz="1000000000000000000"), True),
        ("unknown-option-json", _verify_args(extra=("--bogus",)), True),
        ("write-flag-yes-json", _verify_args(extra=("--yes",)), True),
        ("write-flag-dry-run-json", _verify_args(extra=("--dry-run",)), True),
        ("write-flag-optin-json", _verify_args(extra=("--allow-real-graded-attempt",)), True),
        ("unknown-option-human", _verify_args(json_output=False, extra=("--bogus",)), False),
    ]
    for label, argv, json_mode in usage_cases:
        result = tc.run(argv)
        _check_usage(tc, result, label, json_mode=json_mode)
        for token in ("--bogus", "--yes", "--dry-run", "--allow-real-graded-attempt", "abc"):
            if token in argv and (token in result.stdout or token in result.stderr):
                raise AssertionError(f"{label}: rejected token {token!r} leaked")
        _clean(result, label)
        checks.append(label)
    return {"checks": len(checks), "verified": checks}


@case(
    "ATT-08-attempt-verify-absent-cursor",
    "verify refuses an absent cursor without network, creates only the 0600 lock and reports JSON/human",
    "ATT-08",
)
def att_08_attempt_verify_absent_cursor(tc: Any) -> dict[str, Any]:
    cfg = tc.root / "absent-verify-config"
    env = {
        "LH_CONFIG_DIR" if tc.is_native else "LIGHTHOUSE_CONFIG_DIR": str(cfg)
    }
    cursor_path = cfg / CURSOR_NAME
    lock_path = cfg / "learner-10-20.lock"

    for label, json_mode in (("absent-human", False), ("absent-json", True)):
        result = tc.run(_verify_args(json_output=json_mode), extra_env=env)
        if json_mode:
            _assert_start_error(
                tc,
                result,
                label,
                classification=ASSERT_PARITY,
                native_code="refused",
                native_message=NOT_OPEN_MESSAGE,
                reference_message=NOT_OPEN_MESSAGE,
            )
        else:
            _assert_human_error(result, label, NOT_OPEN_MESSAGE)
        if result.requests:
            raise AssertionError(f"{label}: contacted the fixture: {len(result.requests)}")
        if not cfg.is_dir() or (cfg.stat().st_mode & 0o777) != 0o700:
            raise AssertionError(f"{label}: config directory is not 0700")
        if cursor_path.exists() or cursor_path.is_symlink():
            raise AssertionError(f"{label}: absent cursor was created")
        if not lock_path.is_file() or lock_path.is_symlink():
            raise AssertionError(f"{label}: lock is not a regular file")
        if (lock_path.stat().st_mode & 0o777) != 0o600:
            raise AssertionError(f"{label}: lock mode is not 0600")
        expected_tree = {"learner-10-20.lock": ("file", b"", 0o600)}
        if tree_state(cfg) != expected_tree:
            raise AssertionError(
                f"{label}: config tree mismatch: {tree_state(cfg)!r} != {expected_tree!r}"
            )
    return {"checks": 2, "cursor_created": False}


@case(
    "ATT-08-attempt-verify-account-and-unstarted",
    "verify checks account ownership before an unknown start identity and maps whoami failures",
    "ATT-08",
)
def att_08_attempt_verify_account_and_unstarted(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    cursor_path = _create_uncertain_start_cursor(tc)
    before_raw = cursor_path.read_bytes()

    _install_verify_routes(tc, identifier=9999)
    wrong = tc.run(_verify_args())
    _assert_refusal(
        tc,
        wrong,
        _assertion_label(tc, "unstarted-wrong-account", ASSERT_PARITY),
        OTHER_ACCOUNT_MESSAGE,
    )
    assert_requests(wrong, [("GET", WHOAMI_PATH)], "unstarted-wrong-account", cookies=cookies)
    if cursor_path.read_bytes() != before_raw:
        raise AssertionError("unstarted-wrong-account: cursor changed")
    assert_no_secrets_in_result(wrong, secrets, "unstarted-wrong-account")

    _install_verify_routes(tc, identifier=4242)
    no_id = tc.run(_verify_args())
    _assert_refusal(
        tc,
        no_id,
        _assertion_label(tc, "unstarted-same-account", ASSERT_PARITY),
        START_NO_ID_MESSAGE,
    )
    assert_requests(no_id, [("GET", WHOAMI_PATH)], "unstarted-same-account", cookies=cookies)
    if cursor_path.read_bytes() != before_raw:
        raise AssertionError("unstarted-same-account: cursor changed")

    # A forbidden whoami reports the account error, not unknown, and leaves the cursor alone.
    _install_verify_routes(
        tc,
        overrides={("GET", WHOAMI_PATH): Reply.json(403, {"Message": "signed out"})},
    )
    forbidden = tc.run(_verify_args())
    _failure(
        tc,
        forbidden,
        _assertion_label(tc, "verify-whoami-forbidden", ASSERT_PARITY_MESSAGE_MAPPING),
        native_code="permission",
        message=NATIVE_ACCOUNT_FORBIDDEN,
        reference_message=REFERENCE_ACCOUNT_FORBIDDEN,
        classification=ASSERT_PARITY_MESSAGE_MAPPING,
    )
    assert_requests(forbidden, [("GET", WHOAMI_PATH)], "verify-whoami-forbidden", cookies=cookies)
    if cursor_path.read_bytes() != before_raw:
        raise AssertionError("verify-whoami-forbidden: cursor changed")
    assert_no_secrets_in_result(forbidden, secrets, "verify-whoami-forbidden")
    return {"checks": 3}


@case(
    "ATT-08-attempt-verify-submitted-json-human",
    "verify settles an active cursor from the submissions row and receipt in JSON and human modes",
    "ATT-08",
)
def att_08_attempt_verify_submitted_json_human(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets = _setup_active(tc)
    initial_state = _decrypt_cursor(tc, cursor_path)
    _install_verify_routes(
        tc,
        listing=_listing_reply(_listing_page(grade="5 / 10", number="Attempt 3")),
        receipt=_receipt_reply(_receipt_page()),
    )
    result = tc.run(_verify_args())
    label = _assertion_label(tc, "verify-submitted-json", ASSERT_PARITY)
    data = parse_success(tc, result, label)
    _assert_submitted_data(data, label, number=3, score=5.0, out_of=10.0, percent=None)
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", LISTING_PATH),
            ("GET", RECEIPT_PATH),
        ],
        label,
        cookies=cookies,
    )
    _assert_doc_headers(result, 1, label, referer_path=None)
    _assert_doc_headers(result, 2, label, referer_path=_attempt_frame_route(1, 30))

    state = _decrypt_cursor(tc, cursor_path)
    expected_state = {**initial_state, "status": "submitted", "operation": None}
    if state != expected_state:
        raise AssertionError(f"{label}: cursor not settled: {state!r} != {expected_state!r}")
    if (cursor_path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{label}: cursor mode changed")
    settled_raw = cursor_path.read_bytes()
    assert_no_secrets_in_result(result, secrets, label)

    # A second (human) run is read-only: nested markup, an alternate grade and no cursor rewrite.
    _install_verify_routes(
        tc,
        listing=_listing_reply(
            _listing_page(
                grade="<span>7</span> / <span>8</span> - 87,5 %",
                number=" Attempt 4 ",
            )
        ),
        receipt=_receipt_reply(
            _receipt_page(
                heading="<span>Your work</span> has been saved and submitted",
                extra="<script>var still='still in progress';</script><template>still in progress</template>",
            )
        ),
    )
    human = tc.run(_verify_args(json_output=False))
    human_label = _assertion_label(tc, "verify-submitted-human", ASSERT_PARITY)
    expect_exit(human, 0, human_label)
    if human.stderr != "":
        raise AssertionError(f"{human_label}: unexpected stderr: {human.stderr[:300]!r}")
    human_data = json.loads(human.stdout)
    _assert_submitted_data(human_data, human_label, number=4, score=7.0, out_of=8.0, percent=87.5)
    assert_requests(
        human,
        [
            ("GET", WHOAMI_PATH),
            ("GET", LISTING_PATH),
            ("GET", RECEIPT_PATH),
        ],
        human_label,
        cookies=cookies,
    )
    _assert_doc_headers(human, 1, human_label, referer_path=None)
    _assert_doc_headers(human, 2, human_label, referer_path=_attempt_frame_route(1, 30))
    if cursor_path.read_bytes() != settled_raw:
        raise AssertionError(f"{human_label}: already-submitted cursor bytes were rewritten")
    assert_no_secrets_in_result(human, secrets, human_label)

    # A cursor from an older CLI without view keys sends no receipt Referer.
    _rewrite_cursor(
        tc,
        cursor_path,
        lambda state: (
            [state.pop(key, None) for key in ("tab_id", "frame_page", "show_incorrect_only", "page_state")],
            state.update(status="active", operation=None),
        ),
    )
    legacy_before = _decrypt_cursor(tc, cursor_path)
    _install_verify_routes(
        tc,
        listing=_listing_reply(_listing_page(grade="9 / 10", number="Attempt 5")),
        receipt=_receipt_reply(_receipt_page()),
    )
    legacy = tc.run(_verify_args())
    legacy_label = _assertion_label(tc, "verify-submitted-legacy-cursor", ASSERT_PARITY)
    legacy_data = parse_success(tc, legacy, legacy_label)
    _assert_submitted_data(legacy_data, legacy_label, number=5, score=9.0, out_of=10.0, percent=None)
    _assert_doc_headers(legacy, 2, legacy_label, referer_path=None)
    legacy_state = _decrypt_cursor(tc, cursor_path)
    if legacy_state != {**legacy_before, "status": "submitted", "operation": None}:
        raise AssertionError(f"{legacy_label}: legacy cursor settlement mismatch: {legacy_state!r}")
    return {"checks": 3, "settled": True, "legacy_referer": False}


@case(
    "ATT-08-attempt-verify-grade-cells",
    "verify parses score, out-of and percent variants from the submissions row grade cell",
    "ATT-08",
)
def att_08_attempt_verify_grade_cells(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets = _setup_active(tc)
    _install_verify_routes(
        tc,
        listing=_listing_reply(_listing_page(number="Attempt 1")),
        receipt=_receipt_reply(_receipt_page()),
    )
    setup = tc.run(_verify_args())
    setup_label = _assertion_label(tc, "grade-setup", ASSERT_PARITY)
    parse_success(tc, setup, setup_label)
    submitted_raw = cursor_path.read_bytes()

    variants: list[tuple[str, str, float | None, float | None, float | None]] = [
        ("5 / 10", "5 / 10", 5.0, 10.0, None),
        ("4.5 / 10 - 45,5 %", "4.5 / 10 - 45,5 %", 4.5, 10.0, 45.5),
        ("80 %", "80 %", None, None, 80.0),
        ("pending-evaluation", "Pending Evaluation", None, None, None),
        ("trailing-percent-extra", "10 / 10 - 100 % extra", 10.0, 10.0, None),
        ("decimal-watermark", "6 / 8 - 75,25 %", 6.0, 8.0, 75.25),
        ("empty-cell", "", None, None, None),
        ("too-many-digits", "1234567890 / 10", None, None, None),
        ("hidden-points", "<span>7</span> / <span>8</span> - 87.5 %", 7.0, 8.0, 87.5),
    ]
    observations: list[dict[str, Any]] = []
    for label, cell, score, out_of, percent in variants:
        _install_verify_routes(
            tc,
            listing=_listing_reply(_listing_page(grade=cell, number="Attempt 2")),
            receipt=_receipt_reply(_receipt_page()),
        )
        result = tc.run(_verify_args())
        tagged = _assertion_label(tc, f"grade-{label}", ASSERT_PARITY)
        data = parse_success(tc, result, tagged)
        _assert_submitted_data(data, tagged, number=2, score=score, out_of=out_of, percent=percent)
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", LISTING_PATH),
                ("GET", RECEIPT_PATH),
            ],
            tagged,
            cookies=cookies,
        )
        if cursor_path.read_bytes() != submitted_raw:
            raise AssertionError(f"{tagged}: submitted cursor bytes were rewritten")
        assert_no_secrets_in_result(result, secrets, tagged)
        observations.append(
            {
                "variant": label,
                "score": score,
                "out_of": out_of,
                "percent": percent,
            }
        )

    # A leading zero in the attempt number is parsed as its integer value.
    _install_verify_routes(
        tc,
        listing=_listing_reply(_listing_page(grade="", number="Attempt 01")),
        receipt=_receipt_reply(_receipt_page()),
    )
    leading = tc.run(_verify_args())
    leading_label = _assertion_label(tc, "grade-leading-zero-number", ASSERT_PARITY)
    leading_data = parse_success(tc, leading, leading_label)
    _assert_submitted_data(leading_data, leading_label, number=1, score=None, out_of=None, percent=None)
    if cursor_path.read_bytes() != submitted_raw:
        raise AssertionError(f"{leading_label}: submitted cursor bytes were rewritten")
    assert_no_secrets_in_result(leading, secrets, leading_label)
    return {"variants": observations, "leading_zero_number": 1}


@case(
    "ATT-08-attempt-verify-in-progress-untimed",
    "verify reports an in-progress attempt without reading its receipt or timer and keeps the cursor",
    "ATT-08",
    "ATT-16",
)
def att_08_attempt_verify_in_progress_untimed(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets = _setup_active(tc)
    before_raw = cursor_path.read_bytes()

    _install_verify_routes(
        tc,
        listing=_listing_reply(_listing_page(number="Attempt 2", row_extra="<td>In progress</td>")),
        receipt=_receipt_reply(_receipt_page()),
        timer=_timer_frame(started_seconds=int(time.time()) - 5),
    )
    human = tc.run(_verify_args(json_output=False))
    _assert_human_error(human, "in-progress-human", NOT_SUBMITTED_MESSAGE)
    assert_requests(
        human,
        [("GET", WHOAMI_PATH), ("GET", LISTING_PATH)],
        "in-progress-human",
        cookies=cookies,
    )
    if cursor_path.read_bytes() != before_raw:
        raise AssertionError("in-progress-human: cursor changed")

    variants = [
        ("in-progress", "Attempt 2", "<td>In progress</td>", None),
        ("auto-grading-in-progress", "Attempt 1", "<td>Auto-grading in progress</td>", "5 / 10"),
        ("progress-substring-nested", "Attempt 3", "<td><span>IN</span> PROGRESS</td>", None),
    ]
    for label, number, extra, grade in variants:
        _install_verify_routes(
            tc,
            listing=_listing_reply(_listing_page(number=number, row_extra=extra, grade=grade)),
            receipt=_receipt_reply(_receipt_page()),
            timer=_timer_frame(started_seconds=int(time.time()) - 5),
        )
        result = tc.run(_verify_args())
        tagged = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_refusal(tc, result, tagged, NOT_SUBMITTED_MESSAGE)
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", LISTING_PATH)],
            tagged,
            cookies=cookies,
        )
        if cursor_path.read_bytes() != before_raw:
            raise AssertionError(f"{tagged}: cursor changed")
        assert_no_secrets_in_result(result, secrets, tagged)
    return {"variants": len(variants) + 1, "receipt_read": False, "timer_read": False}


@case(
    "ATT-08-attempt-verify-status-unicode",
    "verify matches Python listing control whitespace splitting and Unicode casefold while preserving receipt whitespace",
    "ATT-08",
)
def att_08_attempt_verify_status_unicode(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets = _setup_active(tc)
    before_raw = cursor_path.read_bytes()
    checks = 0

    def _restore() -> None:
        cursor_path.write_bytes(before_raw)
        cursor_path.chmod(0o600)

    def _run(
        label: str,
        listing: str,
        receipt: str,
        *,
        outcome: str,
    ) -> None:
        nonlocal checks
        _restore()
        _install_verify_routes(
            tc,
            listing=_listing_reply(listing),
            receipt=_receipt_reply(receipt),
        )
        result = tc.run(_verify_args())
        tagged = _assertion_label(tc, label, ASSERT_PARITY)
        if outcome == "not-submitted":
            _assert_refusal(tc, result, tagged, NOT_SUBMITTED_MESSAGE)
            assert_requests(
                result,
                [("GET", WHOAMI_PATH), ("GET", LISTING_PATH)],
                tagged,
                cookies=cookies,
            )
            if cursor_path.read_bytes() != before_raw:
                raise AssertionError(f"{tagged}: cursor changed")
        elif outcome == "unknown":
            _failure(
                tc,
                result,
                tagged,
                native_code="unknown_outcome",
                message=UNKNOWN_MESSAGE,
            )
            assert_requests(
                result,
                [("GET", WHOAMI_PATH), ("GET", LISTING_PATH), ("GET", RECEIPT_PATH)],
                tagged,
                cookies=cookies,
            )
            if cursor_path.read_bytes() != before_raw:
                raise AssertionError(f"{tagged}: cursor changed")
        else:
            data = parse_success(tc, result, tagged)
            _assert_submitted_data(
                data,
                tagged,
                number=1,
                score=None,
                out_of=None,
                percent=None,
            )
            assert_requests(
                result,
                [("GET", WHOAMI_PATH), ("GET", LISTING_PATH), ("GET", RECEIPT_PATH)],
                tagged,
                cookies=cookies,
            )
        assert_no_secrets_in_result(result, secrets, tagged)
        checks += 1

    valid_listing = _listing_page()
    valid_receipt = _receipt_page()
    for cp in (0x1C, 0x1D, 0x1E, 0x1F):
        _run(
            f"listing-separator-{cp:02x}",
            _listing_page(row_extra=f"<td>In{chr(cp)}Progress</td>"),
            valid_receipt,
            outcome="not-submitted",
        )
    for label, row_extra in (
        ("listing-sharp-s", "<td>In Progre\u00df</td>"),
        ("listing-capital-sharp-s", "<td>IN PROGRE\u1e9e</td>"),
        ("listing-long-s", "<td>In Progre\u017f\u017f</td>"),
        ("control-listing-ascii", "<td>In Progress</td>"),
        ("control-listing-nbsp", "<td>In\u00a0Progress</td>"),
    ):
        _run(
            label,
            _listing_page(row_extra=row_extra),
            valid_receipt,
            outcome="not-submitted",
        )
    _run(
        "control-listing-template",
        _listing_page(row_extra="<template><td>In Progress</td></template>"),
        valid_receipt,
        outcome="submitted",
    )
    for label, extra in (
        ("receipt-sharp-s", "<p>Still In Progre\u00df</p>"),
        ("receipt-capital-sharp-s", "<p>STILL IN PROGRE\u1e9e</p>"),
        ("receipt-mixed-nodes", "<p>Still <b>In</b> Progre\u00df</p>"),
        ("control-receipt-ascii", "<p>Still in progress</p>"),
    ):
        _run(
            label,
            valid_listing,
            _receipt_page(extra=extra),
            outcome="unknown",
        )
    for label, extra in (
        ("control-receipt-x1c-inside", "<p>Still\x1cIn\x1cProgress</p>"),
        ("control-receipt-nbsp-inside", "<p>Still In\u00a0Progress</p>"),
    ):
        _run(
            label,
            valid_listing,
            _receipt_page(extra=extra),
            outcome="submitted",
        )
    _run("control-submitted", valid_listing, valid_receipt, outcome="submitted")
    return {"checks": checks, "read_only": True}


@case(
    "ATT-08-attempt-verify-unknown-and-session",
    "verify refuses malformed or failed listings and receipts as unknown and propagates session expiry",
    "ATT-08",
)
def att_08_attempt_verify_unknown_and_session(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets = _setup_active(tc)
    before_raw = cursor_path.read_bytes()
    valid_listing = _listing_reply(_listing_page(number="Attempt 1", grade="5 / 10"))
    valid_receipt = _receipt_reply(_receipt_page())

    variants: list[tuple[str, Any, Any, int, str | None]] = [
        ("listing-403", Reply.json(403, {"Message": "denied"}), None, 2, "403"),
        ("listing-500", Reply.json(500, {"Message": "boom"}), None, 2, "500"),
        ("listing-429", Reply.json(429, {"Message": "slow"}), None, 2, "429"),
        ("listing-json-no-anchors", Reply.json(200, ["not", "html"]), None, 2, "no-matching-anchor"),
        ("receipt-403", valid_listing, Reply.json(403, {"Message": "denied"}), 3, "403"),
        ("receipt-500", valid_listing, Reply.json(500, {"Message": "boom"}), 3, "500"),
        (
            "duplicate-anchor",
            _listing_reply(
                _listing_page(
                    extra_row=(
                        '<table><tr><td><a href="/d2l/lms/quizzing/user/'
                        'quiz_submissions_attempt.d2l?qi=20&amp;ai=30&amp;ou=10">Attempt 2</a>'
                        "</td></tr></table>"
                    )
                )
            ),
            None,
            2,
            "duplicate",
        ),
        (
            "anchor-outside-row",
            _listing_reply(_listing_page(inside_row=False)),
            None,
            2,
            "outside-row",
        ),
        (
            "wrong-link-text",
            _listing_reply(_listing_page(number="Not Attempt 1")),
            valid_receipt,
            3,
            "still-fetches-receipt",
        ),
        (
            "number-too-long",
            _listing_reply(_listing_page(number="Attempt 1234567")),
            valid_receipt,
            3,
            "seven-digits",
        ),
        (
            "receipt-missing-heading",
            valid_listing,
            _receipt_reply(_receipt_page(heading="Submission receipt")),
            3,
            "no-h2",
        ),
        (
            "receipt-trailing-text-heading",
            valid_listing,
            _receipt_reply(_receipt_page(heading=f"{HEADING}!")),
            3,
            "heading-punctuation",
        ),
        (
            "receipt-still-in-progress",
            valid_listing,
            _receipt_reply(
                _receipt_page(extra="<p>This quiz is <b>Still In Progress</b></p>")
            ),
            3,
            "visible-still-in-progress",
        ),
        (
            "receipt-heading-in-comment-only",
            valid_listing,
            _receipt_reply(f"<html><!-- <h2>{HEADING}</h2> --><body>x</body></html>"),
            3,
            "commented-heading",
        ),
    ]
    observations: list[dict[str, Any]] = []
    for label, listing, receipt, request_count, note in variants:
        _install_verify_routes(tc, listing=listing, receipt=receipt)
        result = tc.run(_verify_args())
        tagged = _assertion_label(tc, f"unknown-{label}", ASSERT_PARITY)
        _failure(
            tc,
            result,
            tagged,
            native_code="unknown_outcome",
            message=UNKNOWN_MESSAGE,
        )
        expected_requests = [
            ("GET", WHOAMI_PATH),
            ("GET", LISTING_PATH),
            ("GET", RECEIPT_PATH),
        ][:request_count]
        assert_requests(result, expected_requests, tagged, cookies=cookies)
        if cursor_path.read_bytes() != before_raw:
            raise AssertionError(f"{tagged}: cursor changed")
        assert_no_secrets_in_result(result, secrets, tagged)
        observations.append({"variant": label, "requests": request_count, "note": note})

    session_variants = [
        (
            "listing-401",
            Reply.json(401, {"Message": "expired"}),
            None,
            [("GET", WHOAMI_PATH), ("GET", LISTING_PATH)],
        ),
        (
            "listing-login-redirect",
            Reply(
                status=302,
                headers={"Location": "https://lighthouse.manipal.edu/d2l/login?target=quiz"},
            ),
            None,
            [("GET", WHOAMI_PATH), ("GET", LISTING_PATH)],
        ),
        (
            "receipt-401",
            valid_listing,
            Reply.json(401, {"Message": "expired"}),
            [("GET", WHOAMI_PATH), ("GET", LISTING_PATH), ("GET", RECEIPT_PATH)],
        ),
    ]
    for label, listing, receipt, expected in session_variants:
        _install_verify_routes(tc, listing=listing, receipt=receipt)
        result = tc.run(_verify_args())
        tagged = _assertion_label(tc, f"session-{label}", ASSERT_PARITY_MESSAGE_MAPPING)
        _failure(
            tc,
            result,
            tagged,
            native_code="session_expired",
            message=NATIVE_SESSION_EXPIRED,
            reference_message=REFERENCE_SESSION_EXPIRED,
            classification=ASSERT_PARITY_MESSAGE_MAPPING,
        )
        assert_requests(result, expected, tagged, cookies=cookies)
        if cursor_path.read_bytes() != before_raw:
            raise AssertionError(f"{tagged}: cursor changed")
        observations.append({"variant": label, "session_expired": True})
    return {"variants": observations}


@case(
    "ATT-16-attempt-verify-timed-awaiting-submit",
    "verify refreshes a timed attempt timer after its deadline and reports awaiting auto-submit or reopened time",
    "ATT-16",
    "ATT-08",
)
def att_16_attempt_verify_timed_awaiting(tc: Any) -> dict[str, Any]:
    timed_started = int(time.time()) - 5
    cursor_path, cookies, secrets = _setup_active(tc, timed=True, started_seconds=timed_started)
    fresh_state = _decrypt_cursor(tc, cursor_path)
    _assert_stored_timer(
        fresh_state.get("timer"),
        started_seconds=timed_started,
        tag="verify-timed-setup",
    )
    fresh_raw = cursor_path.read_bytes()

    # The stored timer has not run out yet: no timer request is sent.
    _install_verify_routes(
        tc,
        listing=_listing_reply(_listing_page(row_extra="<td>In progress</td>")),
        timer=Reply.json(500, {"Message": "timer should not be read"}),
    )
    not_up = tc.run(_verify_args())
    not_up_label = _assertion_label(tc, "timer-not-yet-up", ASSERT_PARITY)
    _assert_refusal(tc, not_up, not_up_label, NOT_SUBMITTED_MESSAGE)
    assert_requests(
        not_up,
        [("GET", WHOAMI_PATH), ("GET", LISTING_PATH)],
        not_up_label,
        cookies=cookies,
    )
    if cursor_path.read_bytes() != fresh_raw:
        raise AssertionError(f"{not_up_label}: cursor changed")

    # Rewrite the stored timer to a passed deadline with auto-submit on.
    def _expire_timer(state: dict[str, Any]) -> None:
        state["timer"] = {
            "limit_seconds": 240,
            "ends_at": round(time.time() - 60.0, 3),
            "clock_offset": 0.0,
            "auto_submit": True,
        }

    _rewrite_cursor(tc, cursor_path, _expire_timer)
    expired_raw = cursor_path.read_bytes()
    in_progress_listing = _listing_reply(_listing_page(row_extra="<td>In progress</td>"))

    # Timer read failures keep the deadline that stands and leave the cursor alone.
    for label, timer_reply in (
        ("timer-403", Reply.json(403, {"Message": "denied"})),
        ("timer-500", Reply.json(500, {"Message": "boom"})),
        ("timer-malformed", text_reply("<html>no timer</html>", content_type="text/html")),
        ("timer-preview", text_reply(_timer_frame(started_seconds=int(time.time()) - 5, preview=True).decode(), content_type="text/html")),
        ("timer-wrong-attempt", text_reply(_timer_frame(attempt_id=31, started_seconds=int(time.time()) - 5).decode(), content_type="text/html")),
    ):
        _install_verify_routes(tc, listing=in_progress_listing, timer=timer_reply)
        result = tc.run(_verify_args())
        tagged = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_refusal(tc, result, tagged, AWAITING_SUBMIT_MESSAGE)
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", LISTING_PATH), ("GET", _timer_route(30))],
            tagged,
            cookies=cookies,
        )
        _assert_doc_headers(result, 2, tagged, referer_path=_attempt_frame_route(1, 30))
        if cursor_path.read_bytes() != expired_raw:
            raise AssertionError(f"{tagged}: cursor changed after timer read failure")
        assert_no_secrets_in_result(result, secrets, tagged)

    # Timer 401 propagates session expiry rather than being treated as awaiting submission.
    _install_verify_routes(tc, listing=in_progress_listing, timer=Reply.json(401, {"Message": "expired"}))
    expired_session = tc.run(_verify_args())
    expired_session_label = _assertion_label(
        tc, "timer-401", ASSERT_PARITY_MESSAGE_MAPPING
    )
    _failure(
        tc,
        expired_session,
        expired_session_label,
        native_code="session_expired",
        message=NATIVE_SESSION_EXPIRED,
        reference_message=REFERENCE_SESSION_EXPIRED,
        classification=ASSERT_PARITY_MESSAGE_MAPPING,
    )
    assert_requests(
        expired_session,
        [("GET", WHOAMI_PATH), ("GET", LISTING_PATH), ("GET", _timer_route(30))],
        expired_session_label,
        cookies=cookies,
    )
    if cursor_path.read_bytes() != expired_raw:
        raise AssertionError(f"{expired_session_label}: cursor changed on timer session expiry")

    # A refreshed timer still past its deadline saves it and reports awaiting auto-submit.
    refreshed_started = int(time.time()) - 300
    _install_verify_routes(
        tc,
        listing=in_progress_listing,
        timer=text_reply(
            _timer_frame(started_seconds=refreshed_started).decode(),
            content_type="text/html",
        ),
    )
    still_pending = tc.run(_verify_args())
    still_pending_label = _assertion_label(tc, "timer-refreshed-past", ASSERT_PARITY)
    _assert_refusal(tc, still_pending, still_pending_label, AWAITING_SUBMIT_MESSAGE)
    assert_requests(
        still_pending,
        [("GET", WHOAMI_PATH), ("GET", LISTING_PATH), ("GET", _timer_route(30))],
        still_pending_label,
        cookies=cookies,
    )
    _assert_doc_headers(still_pending, 2, still_pending_label, referer_path=_attempt_frame_route(1, 30))
    refreshed_state = _decrypt_cursor(tc, cursor_path)
    stored = _assert_stored_timer(
        refreshed_state.get("timer"),
        started_seconds=refreshed_started,
        tag=still_pending_label,
    )
    if refreshed_state.get("status") != "active" or refreshed_state.get("operation") is not None:
        raise AssertionError(f"{still_pending_label}: cursor status changed: {refreshed_state!r}")
    assert_no_secrets_in_result(still_pending, secrets, still_pending_label)

    # A refreshed timer with extra time gives the attempt time back and reports in progress.
    extra_started = int(time.time()) - 10
    _install_verify_routes(
        tc,
        listing=in_progress_listing,
        timer=text_reply(
            _timer_frame(started_seconds=extra_started).decode(),
            content_type="text/html",
        ),
    )
    reopened = tc.run(_verify_args())
    reopened_label = _assertion_label(tc, "timer-refreshed-extra", ASSERT_PARITY)
    _assert_refusal(tc, reopened, reopened_label, NOT_SUBMITTED_MESSAGE)
    assert_requests(
        reopened,
        [("GET", WHOAMI_PATH), ("GET", LISTING_PATH), ("GET", _timer_route(30))],
        reopened_label,
        cookies=cookies,
    )
    reopened_state = _decrypt_cursor(tc, cursor_path)
    extra_timer = _assert_stored_timer(
        reopened_state.get("timer"),
        started_seconds=extra_started,
        tag=reopened_label,
    )
    if reopened_state.get("status") != "active" or reopened_state.get("operation") is not None:
        raise AssertionError(f"{reopened_label}: cursor status changed: {reopened_state!r}")
    assert_no_secrets_in_result(reopened, secrets, reopened_label)

    # A refreshed unenforced timer clears the stored timer and reports in progress.
    _rewrite_cursor(tc, cursor_path, _expire_timer)
    _install_verify_routes(
        tc,
        listing=in_progress_listing,
        timer=text_reply(
            _timer_frame(enforced=False, started_seconds=extra_started).decode(),
            content_type="text/html",
        ),
    )
    unenforced = tc.run(_verify_args())
    unenforced_label = _assertion_label(tc, "timer-refreshed-unenforced", ASSERT_PARITY)
    _assert_refusal(tc, unenforced, unenforced_label, NOT_SUBMITTED_MESSAGE)
    assert_requests(
        unenforced,
        [("GET", WHOAMI_PATH), ("GET", LISTING_PATH), ("GET", _timer_route(30))],
        unenforced_label,
        cookies=cookies,
    )
    unenforced_state = _decrypt_cursor(tc, cursor_path)
    if unenforced_state.get("timer") is not None or unenforced_state.get("status") != "active":
        raise AssertionError(f"{unenforced_label}: timer not cleared: {unenforced_state!r}")
    assert_no_secrets_in_result(unenforced, secrets, unenforced_label)

    # A refreshed time-exceeded frame clamps its end to now and still awaits auto-submit.
    _rewrite_cursor(tc, cursor_path, _expire_timer)
    before_clamped = time.time()
    _install_verify_routes(
        tc,
        listing=in_progress_listing,
        timer=text_reply(
            _timer_frame(
                started_seconds=int(time.time()) - 5,
                time_exceeded=True,
            ).decode(),
            content_type="text/html",
        ),
    )
    clamped = tc.run(_verify_args())
    after_clamped = time.time()
    clamped_label = _assertion_label(tc, "timer-refreshed-time-exceeded", ASSERT_PARITY)
    _assert_refusal(tc, clamped, clamped_label, AWAITING_SUBMIT_MESSAGE)
    assert_requests(
        clamped,
        [("GET", WHOAMI_PATH), ("GET", LISTING_PATH), ("GET", _timer_route(30))],
        clamped_label,
        cookies=cookies,
    )
    clamped_state = _decrypt_cursor(tc, cursor_path)
    clamped_timer = clamped_state.get("timer")
    if (
        not isinstance(clamped_timer, dict)
        or clamped_timer.get("limit_seconds") != 240
        or clamped_timer.get("auto_submit") is not True
        or not before_clamped <= float(clamped_timer.get("ends_at", 0)) <= after_clamped + 6
        or not 0 <= float(clamped_timer.get("clock_offset", -1)) <= 5
    ):
        raise AssertionError(f"{clamped_label}: clamped timer mismatch: {clamped_timer!r}")
    assert_no_secrets_in_result(clamped, secrets, clamped_label)

    # With auto-submit off, a passed deadline is not time-up: no timer is read.
    def _disable_auto_submit(state: dict[str, Any]) -> None:
        state["timer"] = {
            "limit_seconds": 240,
            "ends_at": round(time.time() - 60.0, 3),
            "clock_offset": 0.0,
            "auto_submit": False,
        }

    _rewrite_cursor(tc, cursor_path, _disable_auto_submit)
    auto_off_raw = cursor_path.read_bytes()
    _install_verify_routes(
        tc,
        listing=in_progress_listing,
        timer=Reply.json(500, {"Message": "timer should not be read"}),
    )
    auto_off = tc.run(_verify_args())
    auto_off_label = _assertion_label(tc, "timer-auto-submit-off", ASSERT_PARITY)
    _assert_refusal(tc, auto_off, auto_off_label, NOT_SUBMITTED_MESSAGE)
    assert_requests(
        auto_off,
        [("GET", WHOAMI_PATH), ("GET", LISTING_PATH)],
        auto_off_label,
        cookies=cookies,
    )
    if cursor_path.read_bytes() != auto_off_raw:
        raise AssertionError(f"{auto_off_label}: cursor changed")
    assert_no_secrets_in_result(auto_off, secrets, auto_off_label)

    return {
        "checks": 14,
        "stored_timer": stored,
        "extra_timer": extra_timer,
        "clamped_ends_at": clamped_timer["ends_at"],
    }
