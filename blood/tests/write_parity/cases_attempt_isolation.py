"""Two-sided new-state and cursor-boundary comparisons (ATT-21)."""
from __future__ import annotations

import json
import os
import shutil
import stat
import time
from typing import Any

from auth_parity.harness import synthetic_cookies
from read_parity.support import ORIGIN, expect_exit
from write_parity.cases_attempt import (
    ASSERT_INTENTIONAL_DIVERGENCE,
    ASSERT_PARITY,
    ASSERT_PARITY_MESSAGE_MAPPING,
    ASSERT_REFERENCE_BASELINE,
    CHECKPOINT_INVALID_MESSAGE,
    TAB_ID,
    WHOAMI_PATH,
    _assert_start_error,
    _assertion_label,
    _check_fresh_cursor,
    _decrypt_cursor,
    _install_attempt_flow,
    _page_route,
    _summary_page,
    start_argv,
)
from write_parity.cases_attempt_page import (
    NATIVE_SESSION_EXPIRED,
    NOT_OPEN_MESSAGE,
    OTHER_ACCOUNT_MESSAGE,
    PAGE_PATH,
    REFERENCE_SESSION_EXPIRED,
    _assert_page_get_headers,
    _attempt_frame_route,
    _learner_question,
    _page_body,
    _radios,
    _rewrite_cursor,
    _start_cursor,
)
from write_parity.support import (
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    parse_success,
    seed_cookies,
    text_reply,
)

CASES, case = case_registry()

REFERENCE_INVALID = (
    "The saved quiz attempt checkpoint is invalid. Run attempt start to replace it."
)
ABSENT_STATUS = {
    "mode": "learner",
    "status": "absent",
    "course_id": 10,
    "quiz_id": 20,
}
OLD_MARKERS = (
    "OLD_ATTEMPT_SENTINEL",
    "OLD_SESSION_SENTINEL",
    "OLD_CREDENTIALS_SENTINEL",
    "OLD_AUTHENTICATOR_SENTINEL",
    "OLD_RECEIPT_SENTINEL",
    "OLD_SUBMISSION_SENTINEL",
    "OLD_BREAKER_SENTINEL",
)


def _status_args(*, json_output: bool = True) -> list[str]:
    argv = ["student", "attempt", "status", "10", "20"]
    if json_output:
        argv.append("--json")
    return argv


def _page_args(*, json_output: bool = True) -> list[str]:
    argv = ["student", "attempt", "page", "10", "20"]
    if json_output:
        argv.append("--json")
    return argv


def _foreign_env_key(tc: Any) -> str:
    return "LIGHTHOUSE_CONFIG_DIR" if tc.is_native else "LH_CONFIG_DIR"


def _own_default_dir(tc: Any) -> Any:
    return tc.home / ".config" / ("lh" if tc.is_native else "lighthouse-cli")


def _foreign_default_dir(tc: Any) -> Any:
    return tc.home / ".config" / ("lighthouse-cli" if tc.is_native else "lh")


def _fingerprint(root: Any) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if not root.exists():
        return result
    root_stat = os.lstat(root)
    result["."] = (
        "dir",
        stat.S_IMODE(root_stat.st_mode),
        root_stat.st_mtime_ns,
    )
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        info = os.lstat(path)
        mode = stat.S_IMODE(info.st_mode)
        if stat.S_ISLNK(info.st_mode):
            result[rel] = ("link", mode, os.readlink(path), info.st_mtime_ns)
        elif stat.S_ISDIR(info.st_mode):
            result[rel] = ("dir", mode, info.st_mtime_ns)
        elif stat.S_ISREG(info.st_mode):
            result[rel] = ("file", mode, path.read_bytes(), info.st_mtime_ns)
        else:
            result[rel] = ("other", stat.S_IFMT(info.st_mode), mode, info.st_mtime_ns)
    return result


def _write_private(path: Any, data: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    path.chmod(0o600)


def _install_simple_page(tc: Any, body: bytes, *, whoami: int = 4242) -> None:
    install_routes(
        tc,
        {
            ("GET", WHOAMI_PATH): json_reply({"Identifier": whoami}),
            ("GET", PAGE_PATH): text_reply(
                body.decode("utf-8"), content_type="text/html; charset=utf-8"
            ),
        },
    )


def _assert_no_markers(result: Any, label: str) -> None:
    combined = result.stdout + result.stderr
    for marker in OLD_MARKERS:
        if marker in combined:
            raise AssertionError(f"{label}: output leaked marker {marker!r}")


def _assert_absent_status(
    tc: Any, result: Any, label: str, *, env: dict[str, str | None]
) -> None:
    tag = _assertion_label(tc, label, ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    if data != ABSENT_STATUS:
        raise AssertionError(f"{tag}: status mismatch: {data!r} != {ABSENT_STATUS!r}")
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:300]!r}")
    if result.requests:
        raise AssertionError(f"{tag}: status contacted the fixture")
    _assert_no_markers(result, tag)


def _assert_not_open_page(tc: Any, result: Any, label: str) -> None:
    _assert_start_error(
        tc,
        result,
        label,
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=NOT_OPEN_MESSAGE,
        reference_message=NOT_OPEN_MESSAGE,
    )
    if result.requests:
        raise AssertionError(f"{label}: page contacted the fixture")
    _assert_no_markers(result, label)


@case(
    "ATT-21-attempt-state-isolation",
    "new CLI uses only its own config root for start/status/page and never imports old cursors, cookies, receipts or secrets",
    "ATT-21",
)
def att_21_state_isolation(tc: Any) -> dict[str, Any]:
    own_env = tc.env_name("CONFIG_DIR")
    foreign_env = _foreign_env_key(tc)
    own_default = _own_default_dir(tc)
    foreign_default = _foreign_default_dir(tc)

    # Build a target-valid sealed old session in foreign state, then a
    # different NEW session in the target's own config root.
    old_cookies, old_secrets = seed_cookies(tc, synthetic_cookies("OLDISOL"))
    old_session_bytes = tc.cookie_file.read_bytes()
    new_cookies, new_secrets = seed_cookies(tc, synthetic_cookies("NEWISOL"))

    # Create a valid target-format cursor, then move it to foreign state with a
    # different attempt id and remove it from the own root.
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    setup = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    parse_success(tc, setup, "isolation-setup")
    own_cursor_path = tc.config / "learner-10-20.json"
    own_cursor_bytes = own_cursor_path.read_bytes()

    foreign_root = tc.root / "foreign-old-config"
    foreign_root.mkdir(mode=0o700)
    _write_private(foreign_root / tc.cookie_file.name, old_session_bytes)
    foreign_cursor = foreign_root / "learner-10-20.json"

    def _to_old_attempt(state: dict[str, Any]) -> None:
        state["attempt_id"] = 77
        state["page"] = 1

    foreign_cursor.write_bytes(own_cursor_bytes)
    foreign_cursor.chmod(0o600)
    _rewrite_cursor(tc, foreign_cursor, _to_old_attempt)
    foreign_state = _decrypt_cursor(tc, foreign_cursor)
    if foreign_state.get("attempt_id") != 77:
        raise AssertionError(f"foreign cursor setup mismatch: {foreign_state!r}")
    own_cursor_path.unlink()

    _write_private(foreign_root / "credentials.json", "OLD_CREDENTIALS_SENTINEL")
    _write_private(foreign_root / "authenticator.json", "OLD_AUTHENTICATOR_SENTINEL")
    _write_private(foreign_root / "receipt-77.json", "OLD_RECEIPT_SENTINEL")
    _write_private(foreign_root / "submission-77.json", "OLD_SUBMISSION_SENTINEL")
    _write_private(foreign_root / "relogin_state.json", "OLD_BREAKER_SENTINEL")
    _write_private(foreign_root / "renewal.json", "OLD_BREAKER_SENTINEL")
    foreign_alt_name = "cookies.json" if tc.is_native else "session.json"
    _write_private(foreign_root / foreign_alt_name, "OLD_SESSION_SENTINEL")
    foreign_before = _fingerprint(foreign_root)

    # Explicit own env with foreign env also pointing at valid old state:
    # status/page must stay in the own root and ignore old state.
    foreign_only_env = {
        own_env: None,
        foreign_env: str(foreign_root),
    }
    both_env = {foreign_env: str(foreign_root)}

    status_ignored = tc.run(_status_args(), extra_env=both_env)
    _assert_absent_status(tc, status_ignored, "isolation-status-own", env=both_env)
    if _fingerprint(foreign_root) != foreign_before:
        raise AssertionError("status touched foreign old state")
    if own_cursor_path.exists():
        raise AssertionError("status created a cursor")

    page_ignored = tc.run(_page_args(), extra_env=both_env)
    _assert_not_open_page(tc, page_ignored, "isolation-page-own")
    if _fingerprint(foreign_root) != foreign_before:
        raise AssertionError("page touched foreign old state")
    if own_cursor_path.exists():
        raise AssertionError("page created a cursor")

    # Foreign env ignored when own env is absent: default own root is separate
    # from the valid old state under the foreign env variable.
    status_foreign_env = tc.run(_status_args(), extra_env=foreign_only_env)
    _assert_absent_status(
        tc, status_foreign_env, "isolation-status-foreign-env", env=foreign_only_env
    )
    page_foreign_env = tc.run(_page_args(), extra_env=foreign_only_env)
    _assert_not_open_page(tc, page_foreign_env, "isolation-page-foreign-env")
    if _fingerprint(foreign_root) != foreign_before:
        raise AssertionError("foreign env scenario touched foreign old state")
    if (own_default / "learner-10-20.json").exists():
        raise AssertionError("foreign env scenario created a cursor in the own default root")

    # Default roots with both env variables removed: copy the old state into the
    # other CLI's default tree and verify only the target's own default is used.
    if foreign_default.exists():
        shutil.rmtree(foreign_default)
    foreign_default.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(foreign_root, foreign_default)
    foreign_default.chmod(0o700)
    for child in foreign_default.iterdir():
        if child.is_file():
            child.chmod(0o600)
    default_before = _fingerprint(foreign_default)
    default_env = {own_env: None, foreign_env: None}
    status_default = tc.run(_status_args(), extra_env=default_env)
    _assert_absent_status(tc, status_default, "isolation-status-default", env=default_env)
    page_default = tc.run(_page_args(), extra_env=default_env)
    _assert_not_open_page(tc, page_default, "isolation-page-default")
    if _fingerprint(foreign_default) != default_before:
        raise AssertionError("default-root scenario touched foreign default state")
    if (own_default / "learner-10-20.json").exists():
        raise AssertionError("default-root scenario created a cursor in the own default root")
    if not own_default.is_dir():
        raise AssertionError("target did not use/create its own default config root")

    # Explicit own env fresh start: foreign cursor (attempt 77), old session and
    # markers must be ignored; own session cookies are sent and own cursor created.
    start_env = {foreign_env: str(foreign_root)}
    if tc.is_native:
        start_env["PATH"] = "/nonexistent-bin"
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    start = tc.run(
        start_argv(tc, yes=True, json_output=True, allow_real_native=True),
        extra_env=start_env,
    )
    start_tag = _assertion_label(tc, "isolation-start-own", ASSERT_PARITY)
    data = parse_success(tc, start, start_tag)
    if data.get("attempt_id") != 30 or data.get("page") != 1 or data.get("resumed") is not False:
        raise AssertionError(f"{start_tag}: unexpected fresh start data: {data!r}")
    if start.stderr != "":
        raise AssertionError(f"{start_tag}: unexpected stderr: {start.stderr[:300]!r}")
    if not start.requests or any(request.cookies != new_cookies for request in start.requests):
        raise AssertionError(f"{start_tag}: start did not use only the own NEW session cookies")
    _assert_no_markers(start, start_tag)
    assert_no_secrets_in_result(start, {**old_secrets, **new_secrets}, start_tag)
    if _fingerprint(foreign_root) != foreign_before:
        raise AssertionError("fresh start touched foreign old state")
    if not own_cursor_path.is_file():
        raise AssertionError("fresh start did not write the own cursor")
    if (own_cursor_path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError("own cursor mode is not 0600")
    own_state = _decrypt_cursor(tc, own_cursor_path)
    if own_state.get("attempt_id") != 30 or own_state.get("origin") != ORIGIN:
        raise AssertionError(f"own cursor mismatch: {own_state!r}")
    own_raw = own_cursor_path.read_bytes()

    status_own = tc.run(_status_args(), extra_env=both_env)
    status_tag = _assertion_label(tc, "isolation-status-active", ASSERT_PARITY)
    status_data = parse_success(tc, status_own, status_tag)
    expected_status = {
        "mode": "learner",
        "status": "active",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 1,
        "operation": None,
        "timer": None,
    }
    if status_data != expected_status:
        raise AssertionError(f"{status_tag}: status mismatch: {status_data!r}")
    if status_own.requests:
        raise AssertionError(f"{status_tag}: status contacted the fixture")

    _install_simple_page(
        tc,
        _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))),
    )
    page_own = tc.run(_page_args(), extra_env=both_env)
    page_tag = _assertion_label(tc, "isolation-page-active", ASSERT_PARITY)
    page_data = parse_success(tc, page_own, page_tag)
    if page_data.get("attempt_id") != 30 or page_data.get("page") != 1:
        raise AssertionError(f"{page_tag}: page mismatch: {page_data!r}")
    assert_requests(
        page_own,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1))],
        page_tag,
        cookies=new_cookies,
    )
    _assert_page_get_headers(tc, page_own, page_tag, _attempt_frame_route(1, 30))
    _assert_no_markers(page_own, page_tag)
    if own_cursor_path.read_bytes() != own_raw:
        raise AssertionError(f"{page_tag}: page changed the cursor")
    if _fingerprint(foreign_root) != foreign_before:
        raise AssertionError("own status/page touched foreign old state")

    # Missing own session but valid foreign old session: start must fail closed
    # before any request and never import old cookies or secrets.
    own_cursor_path.unlink()
    tc.cookie_file.unlink()
    missing_env = {foreign_env: str(foreign_root)}
    if tc.is_native:
        missing_env["PATH"] = "/nonexistent-bin"
    missing = tc.run(
        start_argv(tc, yes=True, json_output=True, allow_real_native=True),
        extra_env=missing_env,
    )
    missing_tag = _assertion_label(
        tc, "isolation-no-own-cookies", ASSERT_PARITY_MESSAGE_MAPPING
    )
    _assert_start_error(
        tc,
        missing,
        "isolation-no-own-cookies",
        classification=ASSERT_PARITY_MESSAGE_MAPPING,
        native_code="session_expired",
        native_message=NATIVE_SESSION_EXPIRED,
        reference_message=REFERENCE_SESSION_EXPIRED,
    )
    if missing.requests:
        raise AssertionError(f"{missing_tag}: missing session start contacted the fixture")
    _assert_no_markers(missing, missing_tag)
    if tc.cookie_file.exists() or own_cursor_path.exists():
        raise AssertionError(f"{missing_tag}: missing session start wrote local session/cursor")
    if _fingerprint(foreign_root) != foreign_before:
        raise AssertionError(f"{missing_tag}: missing session start touched foreign old state")
    if _fingerprint(foreign_default) != default_before:
        raise AssertionError("missing session start touched foreign default state")

    return {
        "foreign_roots": 2,
        "own_cookies_used": True,
        "old_state_untouched": True,
        "native_path_less_start": tc.is_native,
        "start_requests": len(start.requests),
    }


@case(
    "ATT-21-attempt-binding-schema-read-only",
    "cursor account/origin/version binding preserves state on refusal and older schema reads safely",
    "ATT-21",
)
def att_21_binding_schema(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets, _ = _start_cursor(tc)
    baseline_tag = "binding-baseline"
    _check_fresh_cursor(tc, cookies, secrets, tag=baseline_tag)
    if cursor_path.parent != tc.config:
        raise AssertionError("cursor is not stored in the target config root")
    raw_before = cursor_path.read_bytes()

    def _set(key: str, value: Any) -> Any:
        def mutate(state: dict[str, Any]) -> None:
            state[key] = value

        return mutate

    _install_simple_page(
        tc,
        _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))),
    )

    # Account binding: another actor cannot read the page; restoring the bound
    # actor recovers without changing the cursor across the refusal.
    _rewrite_cursor(tc, cursor_path, _set("actor_id", 9999))
    wrong_actor_raw = cursor_path.read_bytes()
    wrong_actor_mode = stat.S_IMODE(cursor_path.stat().st_mode)
    wrong_actor_mtime = cursor_path.stat().st_mtime_ns
    other = tc.run(_page_args())
    other_tag = _assertion_label(tc, "binding-other-actor", ASSERT_PARITY)
    _assert_start_error(
        tc,
        other,
        "binding-other-actor",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=OTHER_ACCOUNT_MESSAGE,
        reference_message=OTHER_ACCOUNT_MESSAGE,
    )
    assert_requests(other, [("GET", WHOAMI_PATH)], other_tag, cookies=cookies)
    if (
        cursor_path.read_bytes() != wrong_actor_raw
        or stat.S_IMODE(cursor_path.stat().st_mode) != wrong_actor_mode
        or cursor_path.stat().st_mtime_ns != wrong_actor_mtime
    ):
        raise AssertionError(f"{other_tag}: refusal changed the cursor")

    _rewrite_cursor(tc, cursor_path, _set("actor_id", 4242))
    restored_raw = cursor_path.read_bytes()
    recovered = tc.run(_page_args())
    rec_tag = _assertion_label(tc, "binding-actor-recovered", ASSERT_PARITY)
    rec_data = parse_success(tc, recovered, rec_tag)
    if rec_data.get("attempt_id") != 30 or rec_data.get("page") != 1:
        raise AssertionError(f"{rec_tag}: recovered page mismatch: {rec_data!r}")
    assert_requests(
        recovered,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1))],
        rec_tag,
        cookies=cookies,
    )

    # Origin and schema-version tampering fail locally before auth/network and
    # preserve bytes; reference replaces invalid cursors on start while native
    # refuses protectively (established intentional divergence).
    invalid_classification = (
        ASSERT_INTENTIONAL_DIVERGENCE if tc.is_native else ASSERT_REFERENCE_BASELINE
    )

    def _assert_invalid_status_and_page(label: str) -> bytes:
        before = cursor_path.read_bytes()
        before_mode = stat.S_IMODE(cursor_path.stat().st_mode)
        before_mtime = cursor_path.stat().st_mtime_ns
        status = tc.run(_status_args())
        _assert_start_error(
            tc,
            status,
            f"{label}-status",
            classification=invalid_classification,
            native_code="validation",
            native_message=CHECKPOINT_INVALID_MESSAGE,
            reference_message=REFERENCE_INVALID,
        )
        if status.requests:
            raise AssertionError(f"{label}-status contacted the fixture")
        page = tc.run(_page_args())
        _assert_start_error(
            tc,
            page,
            f"{label}-page",
            classification=invalid_classification,
            native_code="validation",
            native_message=CHECKPOINT_INVALID_MESSAGE,
            reference_message=REFERENCE_INVALID,
        )
        if page.requests:
            raise AssertionError(f"{label}-page contacted the fixture")
        if (
            cursor_path.read_bytes() != before
            or stat.S_IMODE(cursor_path.stat().st_mode) != before_mode
            or cursor_path.stat().st_mtime_ns != before_mtime
        ):
            raise AssertionError(f"{label}: invalid cursor was modified")
        return before

    _rewrite_cursor(tc, cursor_path, _set("origin", "https://other.example"))
    tampered_origin_raw = _assert_invalid_status_and_page("origin-tamper")

    # Starting a cursor with a tampered origin: reference replaces it with a
    # fresh verified attempt; native refuses before network and preserves bytes.
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    if tc.is_native:
        start = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
        _assert_start_error(
            tc,
            start,
            "origin-tamper-start",
            classification=ASSERT_INTENTIONAL_DIVERGENCE,
            native_code="validation",
            native_message=CHECKPOINT_INVALID_MESSAGE,
            reference_message=REFERENCE_INVALID,
        )
        if start.requests:
            raise AssertionError("origin-tamper-start contacted the fixture")
        if cursor_path.read_bytes() != tampered_origin_raw:
            raise AssertionError("origin-tamper-start changed the invalid cursor")
        _rewrite_cursor(tc, cursor_path, _set("origin", ORIGIN))
    else:
        tag = _assertion_label(tc, "origin-tamper-start", ASSERT_REFERENCE_BASELINE)
        start = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
        data = parse_success(tc, start, tag)
        if data.get("attempt_id") != 30 or data.get("resumed") is not False:
            raise AssertionError(f"{tag}: reference did not replace invalid cursor: {data!r}")
        _check_fresh_cursor(tc, cookies, secrets, tag=tag)

    # Schema version mismatch is rejected locally and preserved; then restore
    # the valid version for older-schema compatibility checks.
    if tc.is_native:
        # Native preserved the originally tampered origin bytes; restore origin.
        _rewrite_cursor(tc, cursor_path, _set("version", 2))
    else:
        _rewrite_cursor(tc, cursor_path, _set("version", 2))
    _assert_invalid_status_and_page("version-tamper")
    _rewrite_cursor(tc, cursor_path, _set("version", 1))

    # Older cursor schema without view keys remains readable without rewriting
    # or adding view fields.
    def _older_schema(state: dict[str, Any]) -> None:
        for key in ("tab_id", "frame_page", "show_incorrect_only", "page_state", "timer"):
            state.pop(key, None)
        state["page"] = 1

    _rewrite_cursor(tc, cursor_path, _older_schema)
    old_raw = cursor_path.read_bytes()
    status_old = tc.run(_status_args())
    status_tag = _assertion_label(tc, "older-schema-status", ASSERT_PARITY)
    status_data = parse_success(tc, status_old, status_tag)
    expected_status = {
        "mode": "learner",
        "status": "active",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 1,
        "operation": None,
        "timer": None,
    }
    if status_data != expected_status:
        raise AssertionError(f"{status_tag}: status mismatch: {status_data!r}")
    if status_old.requests:
        raise AssertionError(f"{status_tag}: status contacted the fixture")
    if cursor_path.read_bytes() != old_raw:
        raise AssertionError(f"{status_tag}: status rewrote the older cursor")

    _install_simple_page(
        tc,
        _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))),
    )
    page_old = tc.run(_page_args())
    page_tag = _assertion_label(tc, "older-schema-page", ASSERT_PARITY)
    page_data = parse_success(tc, page_old, page_tag)
    if page_data.get("attempt_id") != 30 or page_data.get("page") != 1:
        raise AssertionError(f"{page_tag}: page mismatch: {page_data!r}")
    assert_requests(
        page_old,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1))],
        page_tag,
        cookies=cookies,
    )
    _assert_page_get_headers(tc, page_old, page_tag, _attempt_frame_route(1, 30))
    if cursor_path.read_bytes() != old_raw:
        raise AssertionError(f"{page_tag}: page rewrote the older cursor")
    if any(
        key in _decrypt_cursor(tc, cursor_path)
        for key in ("tab_id", "frame_page", "show_incorrect_only", "page_state", "timer")
    ):
        raise AssertionError(f"{page_tag}: reading the older cursor added view keys")
    if raw_before == old_raw:
        raise AssertionError("test setup did not differ from the baseline cursor")
    return {
        "account_refusal_preserved": True,
        "origin_version_invalid_preserved": True,
        "older_schema_read_only": True,
    }
