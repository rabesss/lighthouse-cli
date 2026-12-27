"""Local learner attempt status cases (ATT-11), without contacting Brightspace."""
from __future__ import annotations

import json
import time
from typing import Any

from auth_parity.harness import DEFAULT_PASSPHRASE
from auth_parity.store_helpers import native_rewrite_artifact, reference_rewrite_secret
from read_parity.support import expect_exit
from write_parity.cases_attempt import (
    ASSERT_INTENTIONAL_DIVERGENCE,
    ASSERT_PARITY,
    ASSERT_REFERENCE_BASELINE,
    CHECKPOINT_INVALID_MESSAGE,
    CHECKPOINT_UNREADABLE_MESSAGE,
    QUIZ_SETTINGS,
    TAB_ID,
    _assertion_label,
    _create_uncertain_start_cursor,
    _decrypt_cursor,
    _install_attempt_flow,
    _summary_page,
    start_argv,
)
from write_parity.cases_attempt_timed import CURSOR_NAME, _assert_timer_result, _timer_frame
from write_parity.support import (
    assert_no_secrets_in_result,
    case_registry,
    parse_success,
    seed_cookies,
)

CASES, case = case_registry()
STATUS_KEYS = {
    "mode",
    "status",
    "course_id",
    "quiz_id",
    "attempt_id",
    "page",
    "operation",
    "timer",
}
REFERENCE_INVALID = (
    "The saved quiz attempt checkpoint is invalid. Run attempt start to replace it."
)


def _status_args(course: str = "10", quiz: str = "20", *, json_output: bool = False) -> list[str]:
    argv = ["student", "attempt", "status", course, quiz]
    if json_output:
        argv.append("--json")
    return argv


def _status_doc(tc: Any, result: Any, *, json_output: bool, label: str) -> dict[str, Any]:
    expect_exit(result, 0, label)
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:500]!r}")
    try:
        doc = json.loads(result.stdout)
    except ValueError as exc:
        raise AssertionError(f"{label}: stdout is not JSON: {result.stdout[:500]!r}") from exc
    if json_output and tc.is_native:
        if not isinstance(doc, dict) or doc.get("ok") is not True or set(doc) != {"ok", "data"}:
            raise AssertionError(f"{label}: native JSON envelope mismatch: {doc!r}")
        doc = doc["data"]
    if not isinstance(doc, dict):
        raise AssertionError(f"{label}: status document is not an object: {doc!r}")
    return doc


def _rewrite_cursor(tc: Any, path: Any, mutate: Any) -> None:
    if tc.is_native:
        native_rewrite_artifact(path, DEFAULT_PASSPHRASE, mutate)
    else:
        reference_rewrite_secret(path, DEFAULT_PASSPHRASE, mutate)


def _assert_status_error(
    tc: Any,
    result: Any,
    label: str,
    *,
    classification: str,
    native_code: str,
    native_message: str,
) -> None:
    tag = _assertion_label(tc, label, classification)
    expect_exit(result, 1, tag)
    doc = json.loads(result.stdout)
    if tc.is_native:
        expected = {"ok": False, "error": {"code": native_code, "message": native_message}}
        if doc != expected:
            raise AssertionError(f"{tag}: native error mismatch: {doc!r} != {expected!r}")
        expected_stderr = native_message + "\n"
    else:
        expected = {
            "mode": "learner",
            "course_id": 10,
            "quiz_id": 20,
            "error": REFERENCE_INVALID,
        }
        if doc != expected:
            raise AssertionError(f"{tag}: reference error mismatch: {doc!r} != {expected!r}")
        expected_stderr = REFERENCE_INVALID + "\n"
    if result.stderr != expected_stderr:
        raise AssertionError(f"{tag}: stderr mismatch: {result.stderr!r}")


@case(
    "ATT-11-attempt-status-absent-local",
    "attempt status reads an absent local cursor in JSON and human form without network requests or cursor writes",
    "ATT-11",
)
def att_11_attempt_status_absent_local(tc: Any) -> dict[str, Any]:
    seed_cookies(tc)
    cursor_path = tc.config / CURSOR_NAME
    expected = {
        "mode": "learner",
        "status": "absent",
        "course_id": 10,
        "quiz_id": 20,
    }
    json_result = tc.run(_status_args(json_output=True))
    json_tag = _assertion_label(tc, "status-absent-json", ASSERT_PARITY)
    json_doc = _status_doc(tc, json_result, json_output=True, label=json_tag)
    if json_doc != expected:
        raise AssertionError(f"{json_tag}: document mismatch: {json_doc!r} != {expected!r}")
    if json_result.requests:
        raise AssertionError(f"{json_tag}: status contacted the fixture")
    if cursor_path.exists():
        raise AssertionError(f"{json_tag}: status created a learner cursor")

    human_result = tc.run(_status_args())
    human_tag = _assertion_label(tc, "status-absent-human", ASSERT_PARITY)
    human_doc = _status_doc(tc, human_result, json_output=False, label=human_tag)
    if human_doc != expected:
        raise AssertionError(f"{human_tag}: document mismatch: {human_doc!r} != {expected!r}")
    if human_result.requests:
        raise AssertionError(f"{human_tag}: human status contacted the fixture")
    if cursor_path.exists():
        raise AssertionError(f"{human_tag}: human status created a learner cursor")

    help_result = tc.run(["student", "attempt", "--help"])
    expect_exit(help_result, 0, "status-help-list")
    if "status" not in help_result.stdout:
        raise AssertionError("status-help-list: student attempt --help omits status")
    return {
        "document": expected,
        "json_requests": 0,
        "human_requests": 0,
        "cursor_created": False,
    }


@case(
    "ATT-11-attempt-status-active-timed-local",
    "attempt status reports the saved active attempt and timer clock locally in JSON and human form without rewriting",
    "ATT-11",
)
def att_11_attempt_status_active_timed_local(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    enforced_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
    }
    started_seconds = int(time.time()) - 5
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=enforced_settings,
        timer_header=_timer_frame(started_seconds=started_seconds),
    )
    started = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    setup_tag = _assertion_label(tc, "status-timed-setup", ASSERT_PARITY)
    parse_success(tc, started, setup_tag)
    cursor_path = tc.config / CURSOR_NAME
    before_raw = cursor_path.read_bytes()
    before_state = _decrypt_cursor(tc, cursor_path)
    if before_state.get("status") != "active" or before_state.get("attempt_id") != 30:
        raise AssertionError(f"{setup_tag}: unexpected active cursor: {before_state!r}")

    before_run = time.time()
    json_result = tc.run(_status_args(json_output=True))
    after_run = time.time()
    json_tag = _assertion_label(tc, "status-active-json", ASSERT_PARITY)
    json_doc = _status_doc(tc, json_result, json_output=True, label=json_tag)
    if set(json_doc) != STATUS_KEYS:
        raise AssertionError(f"{json_tag}: key set mismatch: {json_doc!r}")
    if (
        json_doc.get("mode") != "learner"
        or json_doc.get("status") != "active"
        or json_doc.get("course_id") != 10
        or json_doc.get("quiz_id") != 20
        or json_doc.get("attempt_id") != 30
        or json_doc.get("page") != 1
        or json_doc.get("operation") is not None
    ):
        raise AssertionError(f"{json_tag}: status fields mismatch: {json_doc!r}")
    _assert_timer_result(
        json_doc.get("timer"),
        started_seconds=started_seconds,
        before_run=before_run,
        after_run=after_run,
        tag=json_tag,
    )
    if json_result.requests:
        raise AssertionError(f"{json_tag}: status contacted the fixture")

    human_result = tc.run(_status_args())
    human_tag = _assertion_label(tc, "status-active-human", ASSERT_PARITY)
    human_doc = _status_doc(tc, human_result, json_output=False, label=human_tag)
    if set(human_doc) != STATUS_KEYS:
        raise AssertionError(f"{human_tag}: key set mismatch: {human_doc!r}")
    if (
        human_doc.get("mode") != "learner"
        or human_doc.get("status") != "active"
        or human_doc.get("attempt_id") != 30
        or human_doc.get("page") != 1
        or human_doc.get("operation") is not None
        or not isinstance(human_doc.get("timer"), dict)
        or human_doc["timer"].get("limit_seconds") != 240
        or human_doc["timer"].get("auto_submit") is not True
    ):
        raise AssertionError(f"{human_tag}: status fields mismatch: {human_doc!r}")
    if human_result.requests:
        raise AssertionError(f"{human_tag}: human status contacted the fixture")

    if cursor_path.read_bytes() != before_raw:
        raise AssertionError("status-active: status rewrote the cursor bytes")
    if _decrypt_cursor(tc, cursor_path) != before_state:
        raise AssertionError("status-active: status changed the cursor state")
    assert_no_secrets_in_result(json_result, secrets, json_tag)
    assert_no_secrets_in_result(human_result, secrets, human_tag)
    return {
        "document": {
            **json_doc,
            "timer": {
                **json_doc["timer"],
                "seconds_left": json_doc["timer"]["seconds_left"],
            },
        },
        "requests": 0,
        "cursor_bytes_unchanged": True,
    }


@case(
    "ATT-11-attempt-status-old-and-unsettled-read-only",
    "attempt status reads older cursor fields and an uncertain no-ID cursor without writing them or contacting Brightspace",
    "ATT-11",
)
def att_11_attempt_status_old_and_unsettled_read_only(tc: Any) -> dict[str, Any]:
    seed_cookies(tc)
    untimed_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": False},
    }
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=untimed_settings,
    )
    started = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    setup_tag = _assertion_label(tc, "status-old-setup", ASSERT_PARITY)
    parse_success(tc, started, setup_tag)
    path = tc.config / CURSOR_NAME

    def _drop_optional(state: dict[str, Any]) -> None:
        state.pop("timer", None)
        state.pop("forward_only", None)
        state.pop("show_incorrect_only", None)
        state.pop("page_state", None)
        state.pop("tab_id", None)
        state.pop("frame_page", None)

    _rewrite_cursor(tc, path, _drop_optional)
    old_raw = path.read_bytes()
    old_result = tc.run(_status_args(json_output=True))
    old_tag = _assertion_label(tc, "status-old-json", ASSERT_PARITY)
    old_doc = _status_doc(tc, old_result, json_output=True, label=old_tag)
    expected_old = {
        "mode": "learner",
        "status": "active",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 1,
        "operation": None,
        "timer": None,
    }
    if old_doc != expected_old:
        raise AssertionError(f"{old_tag}: old cursor status mismatch: {old_doc!r}")
    if old_result.requests:
        raise AssertionError(f"{old_tag}: status contacted the fixture for an old cursor")
    if path.read_bytes() != old_raw:
        raise AssertionError(f"{old_tag}: status rewrote the older cursor")

    path.unlink()
    _create_uncertain_start_cursor(tc)
    uncertain_raw = path.read_bytes()
    uncertain_result = tc.run(_status_args(json_output=True))
    uncertain_tag = _assertion_label(tc, "status-uncertain-json", ASSERT_PARITY)
    uncertain_doc = _status_doc(tc, uncertain_result, json_output=True, label=uncertain_tag)
    expected_uncertain = {
        "mode": "learner",
        "status": "uncertain",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": None,
        "page": None,
        "operation": "start",
        "timer": None,
    }
    if uncertain_doc != expected_uncertain:
        raise AssertionError(f"{uncertain_tag}: uncertain cursor status mismatch: {uncertain_doc!r}")
    if uncertain_result.requests:
        raise AssertionError(f"{uncertain_tag}: status contacted the fixture for an uncertain cursor")
    if path.read_bytes() != uncertain_raw:
        raise AssertionError(f"{uncertain_tag}: status rewrote the uncertain cursor")
    return {
        "old_document": old_doc,
        "uncertain_document": uncertain_doc,
        "requests": 0,
        "cursors_unchanged": True,
    }


@case(
    "ATT-11-attempt-status-corrupt-ciphertext-local",
    "attempt status refuses corrupt ciphertext locally with zero requests and preserves the file bytes",
    "ATT-11",
)
def att_11_attempt_status_corrupt_ciphertext_local(tc: Any) -> dict[str, Any]:
    seed_cookies(tc)
    path = tc.config / CURSOR_NAME
    raw = b"not a sealed learner cursor"
    path.write_bytes(raw)
    path.chmod(0o600)
    result = tc.run(_status_args(json_output=True))
    classification = (
        ASSERT_INTENTIONAL_DIVERGENCE if tc.is_native else ASSERT_REFERENCE_BASELINE
    )
    _assert_status_error(
        tc,
        result,
        "status-corrupt",
        classification=classification,
        native_code="storage",
        native_message=CHECKPOINT_UNREADABLE_MESSAGE,
    )
    if result.requests:
        raise AssertionError("status-corrupt: contacted the fixture")
    if path.read_bytes() != raw:
        raise AssertionError("status-corrupt: changed the corrupt cursor bytes")
    if (path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError("status-corrupt: changed the corrupt cursor mode")
    return {
        "assertion_classification": classification,
        "requests": 0,
        "cursor_preserved": True,
    }


@case(
    "ATT-11-attempt-status-malformed-cursor-local",
    "attempt status refuses a decryptable malformed timer locally with zero requests and preserves the file bytes",
    "ATT-11",
)
def att_11_attempt_status_malformed_cursor_local(tc: Any) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    untimed_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": False},
    }
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=untimed_settings,
    )
    started = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    parse_success(tc, started, _assertion_label(tc, "status-malformed-setup", ASSERT_PARITY))
    path = tc.config / CURSOR_NAME

    def _bad_timer(state: dict[str, Any]) -> None:
        state["timer"] = {"limit_seconds": 240.0, "ends_at": 0, "clock_offset": 0.0, "auto_submit": True}

    _rewrite_cursor(tc, path, _bad_timer)
    raw = path.read_bytes()
    result = tc.run(_status_args(json_output=True))
    classification = (
        ASSERT_INTENTIONAL_DIVERGENCE if tc.is_native else ASSERT_REFERENCE_BASELINE
    )
    _assert_status_error(
        tc,
        result,
        "status-malformed",
        classification=classification,
        native_code="validation",
        native_message=CHECKPOINT_INVALID_MESSAGE,
    )
    if result.requests:
        raise AssertionError("status-malformed: contacted the fixture")
    if path.read_bytes() != raw:
        raise AssertionError("status-malformed: changed the malformed cursor bytes")
    if (path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError("status-malformed: changed the malformed cursor mode")
    return {
        "assertion_classification": classification,
        "requests": 0,
        "cursor_preserved": True,
    }
