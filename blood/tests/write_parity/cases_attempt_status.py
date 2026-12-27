"""Local learner attempt status cases (ATT-11), without contacting Brightspace."""
from __future__ import annotations

import fcntl
import json
import os
import time
from pathlib import Path
from typing import Any

from auth_parity.harness import DEFAULT_PASSPHRASE
from auth_parity.store_helpers import native_rewrite_artifact, reference_rewrite_secret
from read_parity.support import expect_exit
from write_parity.cases_attempt import (
    ASSERT_INTENTIONAL_DIVERGENCE,
    ASSERT_PARITY,
    ASSERT_PARITY_MESSAGE_MAPPING,
    ASSERT_REFERENCE_BASELINE,
    BUSY_LOCK_MESSAGE,
    CHECKPOINT_INVALID_MESSAGE,
    CHECKPOINT_UNREADABLE_MESSAGE,
    NO_KEY_MESSAGE,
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
    tree_state,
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
REFERENCE_GENERIC_ERROR = "Command failed."
LOCK_NAME = "learner-10-20.lock"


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
    reference_message: str = REFERENCE_INVALID,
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
            "error": reference_message,
        }
        if doc != expected:
            raise AssertionError(f"{tag}: reference error mismatch: {doc!r} != {expected!r}")
        expected_stderr = reference_message + "\n"
    if result.stderr != expected_stderr:
        raise AssertionError(f"{tag}: stderr mismatch: {result.stderr!r}")


def _start_untimed_cursor(tc: Any, *, forward_only: bool = False, seed: bool = True) -> Path:
    if seed:
        seed_cookies(tc)
    settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": False},
        "PreventMovingBackwards": forward_only,
    }
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=settings,
    )
    started = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    parse_success(tc, started, _assertion_label(tc, "status-start-setup", ASSERT_PARITY))
    if started.requests == []:
        raise AssertionError("status-start-setup: start did not contact the fixture")
    return tc.config / CURSOR_NAME


def _config_env(tc: Any, path: Path | None = None) -> dict[str, str]:
    key = "LH_CONFIG_DIR" if tc.is_native else "LIGHTHOUSE_CONFIG_DIR"
    return {key: str(tc.config if path is None else path)}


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
    full_raw = path.read_bytes()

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

    path.write_bytes(full_raw)
    path.chmod(0o600)

    def _drop_timer_only(state: dict[str, Any]) -> None:
        state.pop("timer", None)

    _rewrite_cursor(tc, path, _drop_timer_only)
    timerless_raw = path.read_bytes()
    timerless_result = tc.run(_status_args(json_output=True))
    timerless_tag = _assertion_label(tc, "status-before-timed-json", ASSERT_PARITY)
    timerless_doc = _status_doc(tc, timerless_result, json_output=True, label=timerless_tag)
    if timerless_doc != expected_old:
        raise AssertionError(f"{timerless_tag}: timerless cursor mismatch: {timerless_doc!r}")
    if timerless_result.requests:
        raise AssertionError(f"{timerless_tag}: status contacted the fixture")
    if path.read_bytes() != timerless_raw:
        raise AssertionError(f"{timerless_tag}: status rewrote the timerless cursor")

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
        "before_timed_document": timerless_doc,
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
    "ATT-11-attempt-status-local-validation-before-auth",
    "attempt status validates origin, account and cursor fields locally before auth, with zero requests and no rewrites",
    "ATT-11",
)
def att_11_attempt_status_local_validation_before_auth(tc: Any) -> dict[str, Any]:
    path = _start_untimed_cursor(tc)
    tc.cookie_file.unlink(missing_ok=True)
    base_raw = path.read_bytes()
    expected = {
        "mode": "learner",
        "status": "active",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 1,
        "operation": None,
        "timer": None,
    }
    no_auth_result = tc.run(_status_args(json_output=True))
    no_auth_tag = _assertion_label(tc, "status-without-auth-json", ASSERT_PARITY)
    no_auth_doc = _status_doc(tc, no_auth_result, json_output=True, label=no_auth_tag)
    if no_auth_doc != expected:
        raise AssertionError(f"{no_auth_tag}: status without cookies mismatch: {no_auth_doc!r}")
    if no_auth_result.requests:
        raise AssertionError(f"{no_auth_tag}: status contacted the fixture")
    if path.read_bytes() != base_raw:
        raise AssertionError(f"{no_auth_tag}: status rewrote the cursor")

    def _set(key: str, value: Any) -> Any:
        def mutate(state: dict[str, Any]) -> None:
            state[key] = value

        return mutate

    def _set_status_operation(state: dict[str, Any]) -> None:
        state["status"] = "active"
        state["operation"] = "answer"

    mutations = [
        ("origin", _set("origin", "https://other.example")),
        ("actor", _set("actor_id", 0)),
        ("version", _set("version", 2)),
        ("mode", _set("mode", "preview")),
        ("course", _set("course_id", 11)),
        ("quiz", _set("quiz_id", 21)),
        ("page-zero", _set("page", 0)),
        ("attempt-null", _set("attempt_id", None)),
        ("status-closed", _set("status", "closed")),
        ("status-operation", _set_status_operation),
        ("forward-only-type", _set("forward_only", "yes")),
        (
            "timer-extra",
            _set(
                "timer",
                {
                    "limit_seconds": 240,
                    "ends_at": 1.0,
                    "clock_offset": 0.0,
                    "auto_submit": True,
                    "grace_seconds": 60,
                },
            ),
        ),
        ("page-state", _set("page_state", {"page": 99})),
        ("partial-frame", lambda state: state.pop("tab_id", None)),
    ]
    checked: list[str] = []
    for name, mutate in mutations:
        path.write_bytes(base_raw)
        path.chmod(0o600)
        _rewrite_cursor(tc, path, mutate)
        raw = path.read_bytes()
        result = tc.run(_status_args(json_output=True))
        classification = (
            ASSERT_INTENTIONAL_DIVERGENCE if tc.is_native else ASSERT_REFERENCE_BASELINE
        )
        _assert_status_error(
            tc,
            result,
            f"tamper-{name}",
            classification=classification,
            native_code="validation",
            native_message=CHECKPOINT_INVALID_MESSAGE,
            reference_message=REFERENCE_INVALID,
        )
        if result.requests:
            raise AssertionError(f"tamper-{name}: contacted the fixture")
        if path.read_bytes() != raw:
            raise AssertionError(f"tamper-{name}: status rewrote the malformed cursor")
        if (path.stat().st_mode & 0o777) != 0o600:
            raise AssertionError(f"tamper-{name}: status changed the cursor mode")
        checked.append(name)
    return {
        "no_auth_document": no_auth_doc,
        "tampered_cases": checked,
        "requests": 0,
        "cursors_preserved": True,
    }


@case(
    "ATT-11-attempt-status-forward-only-and-states-local",
    "attempt status reports forward-only, submitted and uncertain cursors locally without rewriting or contacting Brightspace",
    "ATT-11",
)
def att_11_attempt_status_forward_only_and_states_local(tc: Any) -> dict[str, Any]:
    path = _start_untimed_cursor(tc, forward_only=True)
    state = _decrypt_cursor(tc, path)
    if state.get("forward_only") is not True:
        raise AssertionError(f"status-forward-only: start did not store forward_only: {state!r}")
    base = {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 1,
        "timer": None,
    }
    active_raw = path.read_bytes()
    active_result = tc.run(_status_args(json_output=True))
    active_tag = _assertion_label(tc, "status-forward-only-json", ASSERT_PARITY)
    active_doc = _status_doc(tc, active_result, json_output=True, label=active_tag)
    expected_active = {**base, "status": "active", "operation": None}
    if active_doc != expected_active:
        raise AssertionError(f"{active_tag}: document mismatch: {active_doc!r}")
    if active_result.requests:
        raise AssertionError(f"{active_tag}: status contacted the fixture")
    if path.read_bytes() != active_raw:
        raise AssertionError(f"{active_tag}: status rewrote the active cursor")

    def _submitted(cursor: dict[str, Any]) -> None:
        cursor["status"] = "submitted"
        cursor["operation"] = None

    _rewrite_cursor(tc, path, _submitted)
    submitted_raw = path.read_bytes()
    submitted_result = tc.run(_status_args(json_output=True))
    submitted_tag = _assertion_label(tc, "status-submitted-json", ASSERT_PARITY)
    submitted_doc = _status_doc(tc, submitted_result, json_output=True, label=submitted_tag)
    expected_submitted = {**base, "status": "submitted", "operation": None}
    if submitted_doc != expected_submitted:
        raise AssertionError(f"{submitted_tag}: document mismatch: {submitted_doc!r}")
    if submitted_result.requests:
        raise AssertionError(f"{submitted_tag}: status contacted the fixture")
    if path.read_bytes() != submitted_raw:
        raise AssertionError(f"{submitted_tag}: status rewrote the submitted cursor")

    def _uncertain_answer(cursor: dict[str, Any]) -> None:
        cursor["status"] = "uncertain"
        cursor["operation"] = "answer"

    _rewrite_cursor(tc, path, _uncertain_answer)
    uncertain_raw = path.read_bytes()
    uncertain_result = tc.run(_status_args(json_output=True))
    uncertain_tag = _assertion_label(tc, "status-uncertain-answer-json", ASSERT_PARITY)
    uncertain_doc = _status_doc(tc, uncertain_result, json_output=True, label=uncertain_tag)
    expected_uncertain = {**base, "status": "uncertain", "operation": "answer"}
    if uncertain_doc != expected_uncertain:
        raise AssertionError(f"{uncertain_tag}: document mismatch: {uncertain_doc!r}")
    if uncertain_result.requests:
        raise AssertionError(f"{uncertain_tag}: status contacted the fixture")
    if path.read_bytes() != uncertain_raw:
        raise AssertionError(f"{uncertain_tag}: status rewrote the uncertain cursor")
    return {
        "active": active_doc,
        "submitted": submitted_doc,
        "uncertain": uncertain_doc,
        "requests": 0,
        "cursors_unchanged": True,
    }


@case(
    "ATT-11-attempt-status-busy-lock-local",
    "attempt status refuses while another process holds the attempt lock, sends nothing, then succeeds after release",
    "ATT-11",
)
def att_11_attempt_status_busy_lock_local(tc: Any) -> dict[str, Any]:
    path = _start_untimed_cursor(tc)
    raw = path.read_bytes()
    state = _decrypt_cursor(tc, path)
    lock_path = tc.config / LOCK_NAME
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        busy = tc.run(_status_args(json_output=True))
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)
    _assert_status_error(
        tc,
        busy,
        "status-busy-lock",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=BUSY_LOCK_MESSAGE,
        reference_message=BUSY_LOCK_MESSAGE,
    )
    if busy.requests:
        raise AssertionError("status-busy-lock: contacted the fixture")
    if path.read_bytes() != raw:
        raise AssertionError("status-busy-lock: changed the cursor bytes")
    if _decrypt_cursor(tc, path) != state:
        raise AssertionError("status-busy-lock: changed the cursor state")

    released = tc.run(_status_args(json_output=True))
    released_tag = _assertion_label(tc, "status-after-lock-release", ASSERT_PARITY)
    released_doc = _status_doc(tc, released, json_output=True, label=released_tag)
    expected = {
        "mode": "learner",
        "status": "active",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 1,
        "operation": None,
        "timer": None,
    }
    if released_doc != expected:
        raise AssertionError(f"{released_tag}: document mismatch: {released_doc!r}")
    if released.requests:
        raise AssertionError(f"{released_tag}: status contacted the fixture")
    if path.read_bytes() != raw:
        raise AssertionError(f"{released_tag}: status rewrote the cursor after lock release")
    return {
        "busy_error": BUSY_LOCK_MESSAGE,
        "document": released_doc,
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


@case(
    "ATT-11-attempt-status-no-key-source-local",
    "attempt status refuses before auth or writes when no key source is configured, preserving the config tree",
    "ATT-11",
)
def att_11_attempt_status_no_key_source_local(tc: Any) -> dict[str, Any]:
    path = _start_untimed_cursor(tc)
    sealed = path.read_bytes()
    cfg = tc.root / "nokey-config"
    cfg.mkdir(parents=True, mode=0o700)
    cfg.chmod(0o700)
    cursor_path = cfg / CURSOR_NAME
    cursor_path.write_bytes(sealed)
    cursor_path.chmod(0o600)
    before_tree = tree_state(cfg)
    result = tc.run(
        _status_args(json_output=True),
        passphrase=None,
        extra_env=_config_env(tc, cfg),
    )
    _assert_status_error(
        tc,
        result,
        "status-no-key",
        classification=ASSERT_PARITY_MESSAGE_MAPPING,
        native_code="storage",
        native_message=NO_KEY_MESSAGE,
        reference_message=REFERENCE_GENERIC_ERROR,
    )
    if result.requests:
        raise AssertionError("status-no-key: contacted the fixture")
    if cursor_path.read_bytes() != sealed:
        raise AssertionError("status-no-key: changed the cursor bytes")
    if tree_state(cfg) != before_tree:
        raise AssertionError(
            f"status-no-key: config tree changed: {tree_state(cfg)!r} != {before_tree!r}"
        )
    return {
        "assertion_classification": ASSERT_PARITY_MESSAGE_MAPPING,
        "outcome": "storage-refusal-before-lock",
        "target_message_mapping": "native reports the missing key source; reference sanitizes to Command failed.",
        "requests": 0,
        "cursor_preserved": True,
    }
