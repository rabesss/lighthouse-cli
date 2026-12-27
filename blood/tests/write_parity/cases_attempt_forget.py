"""Two-sided learner attempt forget checks (ATT-09)."""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
from typing import Any

from auth_parity.harness import DEFAULT_PASSPHRASE, parse_json_document
from write_parity.cases_attempt import (
    ASSERT_INTENTIONAL_DIVERGENCE,
    ASSERT_PARITY,
    ASSERT_PARITY_MESSAGE_MAPPING,
    ASSERT_REFERENCE_BASELINE,
    BUSY_LOCK_MESSAGE,
    NO_KEY_MESSAGE,
    QUIZ_DETAIL_PATH,
    START_NO_ID_MESSAGE,
    STORE_ERROR_MESSAGE,
    SUMMARY_PATH,
    TAB_ID,
    WHOAMI_PATH,
    _assert_refusal,
    _assertion_label,
    _check_fresh_cursor,
    _create_uncertain_start_cursor,
    _decrypt_cursor,
    _install_attempt_flow,
    _start_routes,
    _summary_page,
    start_argv,
)
from write_parity.cases_attempt_safety import _lock_state
from write_parity.support import (
    USAGE_MESSAGE,
    TtyAction,
    assert_no_secrets_in_config,
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    expect_exit,
    install_routes,
    parse_success,
    run_scripted_tty,
    seed_cookies,
    stderr_error_line,
    tree_state,
)

CASES, case = case_registry()

COURSE_ID = 10
QUIZ_ID = 20
CURSOR_NAME = "learner-10-20.json"
LOCK_NAME = "learner-10-20.lock"
NEW_PASSPHRASE = "auth-parity-passphrase-v2"
REFERENCE_GENERIC_ERROR = "Command failed."
NEEDS_YES = "Operation cancelled. Use --yes for non-interactive quiz attempt changes."
FORGET_WARNING = (
    "Forget the CLI's record of your attempt at quiz 20 in course 10? "
    "Brightspace keeps the attempt, and the next start may begin a new graded attempt."
)
FORGET_PROMPT = f"{FORGET_WARNING} [y/N]:"
DELETED = {"mode": "learner", "course_id": COURSE_ID, "quiz_id": QUIZ_ID, "forgotten": True}
ABSENT = {"mode": "learner", "course_id": COURSE_ID, "quiz_id": QUIZ_ID, "forgotten": False}
PLAINTEXT_CURSOR = json.dumps(
    {
        "version": 1,
        "mode": "learner",
        "course_id": COURSE_ID,
        "quiz_id": QUIZ_ID,
        "status": "active",
        "attempt_id": 777,
        "page": 1,
        "marker": "ATT09_PLAINTEXT_CURSOR_SENTINEL",
    },
    separators=(",", ":"),
).encode()


def forget_argv(
    tc: Any,
    course: str = "10",
    quiz: str = "20",
    *,
    yes: bool = False,
    json_output: bool = False,
    extra: tuple[str, ...] = (),
) -> list[str]:
    argv = ["student", "attempt", "forget", course, quiz]
    if yes:
        argv.append("--yes")
    if json_output:
        argv.append("--json")
    argv.extend(extra)
    return argv


def _config_env(tc: Any, path: Path | None = None) -> dict[str, str]:
    key = "LH_CONFIG_DIR" if tc.is_native else "LIGHTHOUSE_CONFIG_DIR"
    return {key: str(tc.config if path is None else path)}


def _assert_result_data(data: Any, expected: dict[str, Any], label: str) -> None:
    if data != expected:
        raise AssertionError(f"{label}: result mismatch: {data!r} != {expected!r}")
    if data.get("forgotten") is not expected["forgotten"]:
        raise AssertionError(f"{label}: forgotten is not boolean {expected['forgotten']!r}: {data!r}")


def _assert_lock_free_at(path: Path, label: str) -> None:
    state = _lock_state(path)
    if (
        state.get("exists") is not True
        or state.get("regular") is not True
        or state.get("mode") != 0o600
        or state.get("busy") is not False
    ):
        raise AssertionError(f"{label}: expected a free 0600 regular lock, got {state!r}")


def _assert_forget_error(
    tc: Any,
    result: Any,
    label: str,
    *,
    classification: str,
    native_code: str,
    native_message: str,
    reference_message: str,
) -> Any:
    tagged = _assertion_label(tc, label, classification)
    expect_exit(result, 1, tagged)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        expected = {
            "ok": False,
            "error": {"code": native_code, "message": native_message},
        }
        if doc != expected:
            raise AssertionError(f"{tagged}: native error mismatch: {doc!r} != {expected!r}")
        stderr_message = native_message
    else:
        expected = {
            "mode": "learner",
            "course_id": COURSE_ID,
            "quiz_id": QUIZ_ID,
            "error": reference_message,
        }
        if doc != expected:
            raise AssertionError(
                f"{tagged}: reference error mismatch: {doc!r} != {expected!r}"
            )
        stderr_message = reference_message
    if stderr_error_line(result) != stderr_message:
        raise AssertionError(f"{tagged}: stderr mismatch: {result.stderr!r}")
    return doc


def _assert_cancelled(
    tc: Any,
    result: Any,
    label: str,
    *,
    json_output: bool,
) -> None:
    tagged = f"{label}[{'native' if tc.is_native else 'reference'}]"
    expect_exit(result, 1, tagged)
    if json_output:
        doc = parse_json_document(result.stdout)
        if tc.is_native:
            expected = {
                "ok": False,
                "error": {"code": "cancelled", "message": NEEDS_YES},
                "details": {"cancelled": True},
            }
        else:
            expected = {"cancelled": True}
        if doc != expected:
            raise AssertionError(
                f"{tagged}: cancel document mismatch: {doc!r} != {expected!r}"
            )
    elif result.stdout != "":
        raise AssertionError(
            f"{tagged}: expected empty human stdout, got {result.stdout[:400]!r}"
        )
    if result.stderr != NEEDS_YES + "\n":
        raise AssertionError(f"{tagged}: stderr mismatch: {result.stderr[:500]!r}")
    if result.requests:
        raise AssertionError(f"{tagged}: cancel contacted the fixture: {len(result.requests)}")


def _assert_usage_error(tc: Any, result: Any, label: str, token: str | None = None) -> None:
    tagged = f"{label}[{'native' if tc.is_native else 'reference'}]"
    expect_exit(result, 1, tagged)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        expected = {
            "ok": False,
            "error": {"code": "usage", "message": USAGE_MESSAGE},
        }
    else:
        expected = {"error": USAGE_MESSAGE}
    if doc != expected:
        raise AssertionError(f"{tagged}: usage document mismatch: {doc!r} != {expected!r}")
    if "Usage:" not in result.stderr or USAGE_MESSAGE not in result.stderr:
        raise AssertionError(f"{tagged}: missing usage diagnostics: {result.stderr[:500]!r}")
    if stderr_error_line(result) != f"Error: {USAGE_MESSAGE}":
        raise AssertionError(f"{tagged}: stderr error line mismatch: {result.stderr!r}")
    if token is not None and (token in result.stdout or token in result.stderr):
        raise AssertionError(f"{tagged}: rejected token was echoed: {token!r}")
    if result.requests:
        raise AssertionError(f"{tagged}: usage error contacted the fixture")


@case(
    "ATT-09-attempt-forget-cli-contract",
    "learner attempt forget help, strict argument validation, non-TTY confirmation gate and JSON/human cancellation",
    "ATT-09",
)
def att_09_attempt_forget_cli_contract(tc: Any) -> dict[str, Any]:
    config_before = tree_state(tc.config)
    checks: list[str] = []
    failures: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            checks.append(label)

    def _assert_clean(result: Any, label: str) -> None:
        if result.requests:
            raise AssertionError(f"{label}: unexpected fixture requests: {len(result.requests)}")
        if tree_state(tc.config) != config_before:
            raise AssertionError(f"{label}: config tree changed")

    def _parent_help() -> None:
        label = "parent-help"
        result = tc.run(["student", "attempt", "--help"])
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
        normalized = " ".join(result.stdout.split())
        for needle in ("start", "forget", "Commands:"):
            if needle not in result.stdout and needle not in normalized:
                raise AssertionError(f"{label}: help lacks {needle!r}: {result.stdout[:500]!r}")
        _assert_clean(result, label)

    def _forget_help() -> None:
        label = "forget-help"
        result = tc.run(forget_argv(tc, extra=("--help",)))
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
        normalized = " ".join(result.stdout.split())
        for needle in (
            "Usage:",
            "student attempt forget",
            "Drop the CLI's record of this quiz's attempt",
            "Brightspace keeps the attempt.",
            "next start may then begin a new graded attempt.",
            "--yes",
            "--json",
            "--help",
        ):
            if needle not in result.stdout and needle not in normalized:
                raise AssertionError(f"{label}: help lacks {needle!r}: {result.stdout[:800]!r}")
        for forbidden in ("--dry-run", "--allow-real-graded-attempt"):
            if forbidden in result.stdout:
                raise AssertionError(f"{label}: help unexpectedly lists {forbidden}")
        _assert_clean(result, label)

    def _usage_cases() -> None:
        cases_text = [
            ("dry-run", forget_argv(tc, yes=True, json_output=True, extra=("--dry-run",)), "--dry-run"),
            (
                "opt-in",
                forget_argv(
                    tc,
                    yes=True,
                    json_output=True,
                    extra=("--allow-real-graded-attempt",),
                ),
                "--allow-real-graded-attempt",
            ),
            ("zero-course", forget_argv(tc, course="0", yes=True, json_output=True), None),
            (
                "missing-quiz",
                ["student", "attempt", "forget", "10", "--yes", "--json"],
                None,
            ),
            (
                "unknown-flag",
                ["student", "attempt", "forget", "10", "20", "--bogus", "--json"],
                "--bogus",
            ),
        ]
        for tag, argv, token in cases_text:
            label = f"usage-{tag}"
            result = tc.run(argv)
            _assert_usage_error(tc, result, label, token)
            _assert_clean(result, label)

        label = "usage-human"
        result = tc.run(forget_argv(tc, yes=True, extra=("--dry-run",)))
        expect_exit(result, 2, label)
        if result.stdout != "":
            raise AssertionError(f"{label}: unexpected stdout: {result.stdout[:300]!r}")
        if stderr_error_line(result) != f"Error: {USAGE_MESSAGE}":
            raise AssertionError(f"{label}: stderr mismatch: {result.stderr[:500]!r}")
        _assert_clean(result, label)

    def _cancel(json_output: bool) -> None:
        label = f"cancel-{'json' if json_output else 'human'}"
        result = tc.run(forget_argv(tc, json_output=json_output))
        _assert_cancelled(tc, result, label, json_output=json_output)
        _assert_clean(result, label)

    def _cancel_before_key() -> None:
        label = "cancel-before-key-preflight"
        empty = tc.root / "cancel-empty-config"
        result = tc.run(
            forget_argv(tc, json_output=True),
            passphrase=None,
            extra_env=_config_env(tc, empty),
        )
        _assert_cancelled(tc, result, label, json_output=True)
        if tree_state(empty) != {}:
            raise AssertionError(f"{label}: config directory was created before confirmation")
        if tree_state(tc.config) != config_before:
            raise AssertionError(f"{label}: default config tree changed")

    _check("parent-help", _parent_help)
    _check("forget-help", _forget_help)
    _check("usage-cases", _usage_cases)
    _check("cancel-json", lambda: _cancel(True))
    _check("cancel-human", lambda: _cancel(False))
    _check("cancel-before-key-preflight", _cancel_before_key)

    if failures:
        raise AssertionError("ATT-09 CLI contract failed: " + " | ".join(failures))
    return {"checks": len(checks), "verified": checks, "usage_message": USAGE_MESSAGE}


@case(
    "ATT-09-attempt-forget-absent-cursor",
    "learner attempt forget succeeds without credentials or network on an absent cursor, creates only the 0600 lock, and reports JSON/human false",
    "ATT-09",
)
def att_09_attempt_forget_absent_cursor(tc: Any) -> dict[str, Any]:
    cfg = tc.root / "absent-config"
    if cfg.exists():
        raise AssertionError("absent-setup: config path unexpectedly exists")
    env = _config_env(tc, cfg)

    human = tc.run(forget_argv(tc, yes=True), extra_env=env)
    label = "absent-human"
    expect_exit(human, 0, label)
    if human.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {human.stderr[:400]!r}")
    data = parse_json_document(human.stdout)
    _assert_result_data(data, ABSENT, label)
    if human.requests:
        raise AssertionError(f"{label}: contacted the fixture: {len(human.requests)}")
    if not cfg.is_dir() or (cfg.stat().st_mode & 0o777) != 0o700:
        raise AssertionError(f"{label}: config directory is not 0700")
    lock_path = cfg / LOCK_NAME
    _assert_lock_free_at(lock_path, label)
    cursor_path = cfg / CURSOR_NAME
    if cursor_path.exists() or cursor_path.is_symlink():
        raise AssertionError(f"{label}: absent cursor was created")
    expected_tree = {LOCK_NAME: ("file", b"", 0o600)}
    if tree_state(cfg) != expected_tree:
        raise AssertionError(
            f"{label}: config tree mismatch: {tree_state(cfg)!r} != {expected_tree!r}"
        )

    json_result = tc.run(
        forget_argv(tc, yes=True, json_output=True),
        extra_env=env,
    )
    label_json = "absent-json"
    json_data = parse_success(tc, json_result, label_json)
    _assert_result_data(json_data, ABSENT, label_json)
    if json_result.stderr != "":
        raise AssertionError(f"{label_json}: unexpected stderr: {json_result.stderr[:400]!r}")
    if json_result.requests:
        raise AssertionError(f"{label_json}: contacted the fixture: {len(json_result.requests)}")
    if tree_state(cfg) != expected_tree:
        raise AssertionError(f"{label_json}: config tree changed on repeat forget")
    _assert_lock_free_at(lock_path, label_json)
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "outcome": "absent-cursor-success",
        "requests": [],
        "lock_created": LOCK_NAME,
    }


@case(
    "ATT-09-attempt-forget-existing-cursor-scoped",
    "learner attempt forget deletes only learner-10-20.json, leaves every neighboring file and cursor untouched, and makes no requests",
    "ATT-09",
)
def att_09_attempt_forget_existing_cursor_scoped(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    paths = _install_attempt_flow(tc, _summary_page(), page=1, attempt_id=30)
    setup = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(setup, 0, "scoped-setup")
    assert_requests(
        setup,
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
        "scoped-setup",
        cookies=cookies,
    )
    cursor_path = tc.config / CURSOR_NAME
    original = cursor_path.read_bytes()
    original_state = _decrypt_cursor(tc, cursor_path)
    decoys = (
        "learner-10-21.json",
        "learner-11-20.json",
        "learner-100-20.json",
        "learner-10-200.json",
        "learner-10-20.json.bak",
    )
    for name in decoys:
        path = tc.config / name
        path.write_bytes(original)
        path.chmod(0o600)
    sentinel = tc.config / "course-config.json"
    sentinel.write_bytes(b'{"marker":"ATT09_COURSE_CONFIG_SENTINEL"}')
    sentinel.chmod(0o600)
    before_tree = tree_state(tc.config)
    _assert_lock_free_at(tc.config / LOCK_NAME, "scoped-before")

    result = tc.run(forget_argv(tc, yes=True, json_output=True))
    label = "scoped-forget"
    data = parse_success(tc, result, label)
    _assert_result_data(data, DELETED, label)
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:400]!r}")
    if result.requests:
        raise AssertionError(f"{label}: contacted the fixture: {len(result.requests)}")
    assert_no_secrets_in_result(result, secrets, label)
    if cursor_path.exists() or cursor_path.is_symlink():
        raise AssertionError(f"{label}: target cursor still exists")
    expected_tree = {
        name: state for name, state in before_tree.items() if name != CURSOR_NAME
    }
    after_tree = tree_state(tc.config)
    if after_tree != expected_tree:
        raise AssertionError(
            f"{label}: neighboring files changed: {sorted(after_tree)!r} != {sorted(expected_tree)!r}"
        )
    _assert_lock_free_at(tc.config / LOCK_NAME, label)
    decoy_state = _decrypt_cursor(tc, tc.config / "learner-10-21.json")
    if decoy_state != original_state:
        raise AssertionError(f"{label}: neighboring cursor state changed")

    repeat = tc.run(forget_argv(tc, yes=True, json_output=True))
    label_repeat = "scoped-repeat"
    repeat_data = parse_success(tc, repeat, label_repeat)
    _assert_result_data(repeat_data, ABSENT, label_repeat)
    if repeat.stderr != "":
        raise AssertionError(f"{label_repeat}: unexpected stderr: {repeat.stderr[:400]!r}")
    if repeat.requests:
        raise AssertionError(f"{label_repeat}: contacted the fixture: {len(repeat.requests)}")
    if tree_state(tc.config) != after_tree:
        raise AssertionError(f"{label_repeat}: config tree changed on repeat forget")
    assert_no_secrets_in_config(tc, secrets)
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "outcome": "scoped-delete",
        "requests": [],
        "preserved": sorted(decoys) + ["course-config.json", "cookies", LOCK_NAME],
    }


@case(
    "ATT-09-attempt-forget-unknown-start-fresh",
    "explicit forget of an unverified start cursor permits a subsequent fresh graded start, with zero forget requests",
    "ATT-09",
)
def att_09_attempt_forget_unknown_start_fresh(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    cursor_path = _create_uncertain_start_cursor(tc)
    before = cursor_path.read_bytes()
    old_state = _decrypt_cursor(tc, cursor_path)

    install_routes(tc, _start_routes(_summary_page()))
    blocked = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_refusal(tc, blocked, "pending-before-forget", START_NO_ID_MESSAGE)
    assert_requests(
        blocked,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        "pending-before-forget",
        cookies=cookies,
    )
    if cursor_path.read_bytes() != before or _decrypt_cursor(tc, cursor_path) != old_state:
        raise AssertionError("pending-before-forget: cursor changed after refusal")

    forget = tc.run(forget_argv(tc, yes=True, json_output=True))
    label = "unknown-forget"
    data = parse_success(tc, forget, label)
    _assert_result_data(data, DELETED, label)
    if forget.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {forget.stderr[:400]!r}")
    if forget.requests:
        raise AssertionError(f"{label}: contacted the fixture: {len(forget.requests)}")
    if cursor_path.exists() or cursor_path.is_symlink():
        raise AssertionError(f"{label}: cursor was not deleted")
    _assert_lock_free_at(tc.config / LOCK_NAME, label)

    paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    fresh = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    label_fresh = "fresh-after-forget"
    fresh_data = parse_success(tc, fresh, label_fresh)
    if (
        fresh_data.get("attempt_id") != 30
        or fresh_data.get("page") != 1
        or fresh_data.get("resumed") is not False
    ):
        raise AssertionError(f"{label_fresh}: unexpected fresh start: {fresh_data!r}")
    assert_requests(
        fresh,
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
        label_fresh,
        cookies=cookies,
    )
    if sum(1 for request in fresh.requests if request.method == "POST") != 1:
        raise AssertionError(f"{label_fresh}: expected exactly one POST")
    _check_fresh_cursor(tc, cookies, secrets, tag=label_fresh)
    assert_no_secrets_in_result(forget, secrets, label)
    assert_no_secrets_in_result(fresh, secrets, label_fresh)
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "outcome": "unknown-forget-fresh-start",
        "requests": [],
        "fresh_attempt_id": 30,
    }


@case(
    "ATT-09-attempt-forget-busy-lock",
    "learner attempt forget refuses while another process holds the quiz attempt lock, then succeeds after release",
    "ATT-09",
)
def att_09_attempt_forget_busy_lock(tc: Any) -> dict[str, Any]:
    _cookies, _secrets = seed_cookies(tc)
    cursor_path = _create_uncertain_start_cursor(tc)
    before = cursor_path.read_bytes()
    old_state = _decrypt_cursor(tc, cursor_path)
    before_tree = tree_state(tc.config)
    lock_path = tc.config / LOCK_NAME
    _assert_lock_free_at(lock_path, "busy-before")

    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        busy = tc.run(forget_argv(tc, yes=True, json_output=True))
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)
    _assert_forget_error(
        tc,
        busy,
        "busy-lock",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=BUSY_LOCK_MESSAGE,
        reference_message=BUSY_LOCK_MESSAGE,
    )
    if busy.requests:
        raise AssertionError(f"busy-lock: contacted the fixture: {len(busy.requests)}")
    if cursor_path.read_bytes() != before:
        raise AssertionError("busy-lock: cursor bytes changed")
    if _decrypt_cursor(tc, cursor_path) != old_state:
        raise AssertionError("busy-lock: cursor state changed")
    if tree_state(tc.config) != before_tree:
        raise AssertionError("busy-lock: config tree changed")
    _assert_lock_free_at(lock_path, "busy-after-release")

    released = tc.run(forget_argv(tc, yes=True, json_output=True))
    label = "busy-release"
    data = parse_success(tc, released, label)
    _assert_result_data(data, DELETED, label)
    if released.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {released.stderr[:400]!r}")
    if released.requests:
        raise AssertionError(f"{label}: contacted the fixture: {len(released.requests)}")
    if cursor_path.exists() or cursor_path.is_symlink():
        raise AssertionError(f"{label}: cursor still exists after lock release")
    _assert_lock_free_at(lock_path, label)
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "outcome": "locked-refusal-then-delete",
        "refusal": BUSY_LOCK_MESSAGE,
        "requests": [],
    }


@case(
    "ATT-09-attempt-forget-unsafe-paths",
    "learner attempt forget refuses symlinked config dirs/parents/cursors/locks and non-regular cursor paths without deleting anything or contacting the server",
    "ATT-09",
)
def att_09_attempt_forget_unsafe_paths(tc: Any) -> dict[str, Any]:
    _cookies, _secrets = seed_cookies(tc)
    seed_cursor = _create_uncertain_start_cursor(tc)
    sealed = seed_cursor.read_bytes()
    failures: list[str] = []
    checks: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            checks.append(label)

    def _write_cursor(directory: Path) -> Path:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.chmod(0o700)
        path = directory / CURSOR_NAME
        path.write_bytes(sealed)
        path.chmod(0o600)
        return path

    def _refuse(
        label: str,
        result: Any,
        config_path: Path,
        before_tree: dict[str, tuple[Any, ...]],
    ) -> None:
        _assert_forget_error(
            tc,
            result,
            label,
            classification=ASSERT_PARITY_MESSAGE_MAPPING,
            native_code="storage",
            native_message=STORE_ERROR_MESSAGE,
            reference_message=REFERENCE_GENERIC_ERROR,
        )
        if result.requests:
            raise AssertionError(f"{label}: contacted the fixture: {len(result.requests)}")
        if tree_state(config_path) != before_tree:
            raise AssertionError(
                f"{label}: protected storage changed: {tree_state(config_path)!r} != {before_tree!r}"
            )

    def _symlink_config_dir() -> None:
        label = "symlink-config-dir"
        real = tc.root / "unsafe-config-real"
        _write_cursor(real)
        link = tc.root / "unsafe-config-link"
        link.symlink_to(real, target_is_directory=True)
        before = tree_state(real)
        result = tc.run(
            forget_argv(tc, yes=True, json_output=True),
            extra_env=_config_env(tc, link),
        )
        _refuse(label, result, real, before)
        if not link.is_symlink() or os.readlink(link) != str(real):
            raise AssertionError(f"{label}: config symlink was changed")

    def _symlink_parent() -> None:
        label = "symlink-parent"
        real_parent = tc.root / "unsafe-parent-real"
        _write_cursor(real_parent / "config")
        link_parent = tc.root / "unsafe-parent-link"
        link_parent.symlink_to(real_parent, target_is_directory=True)
        before = tree_state(real_parent)
        result = tc.run(
            forget_argv(tc, yes=True, json_output=True),
            extra_env=_config_env(tc, link_parent / "config"),
        )
        _refuse(label, result, real_parent, before)
        if not link_parent.is_symlink() or os.readlink(link_parent) != str(real_parent):
            raise AssertionError(f"{label}: parent symlink was changed")

    def _symlink_cursor() -> None:
        label = "symlink-cursor"
        cfg = tc.root / "unsafe-cursor-config"
        cfg.mkdir(parents=True, mode=0o700)
        cfg.chmod(0o700)
        outside = tc.root / "unsafe-cursor-outside.json"
        outside.write_bytes(sealed)
        outside.chmod(0o600)
        cursor = cfg / CURSOR_NAME
        cursor.symlink_to(outside)
        before_tree = tree_state(cfg)
        before_outside = outside.read_bytes()
        result = tc.run(
            forget_argv(tc, yes=True, json_output=True),
            extra_env=_config_env(tc, cfg),
        )
        _assert_forget_error(
            tc,
            result,
            label,
            classification=ASSERT_PARITY_MESSAGE_MAPPING,
            native_code="storage",
            native_message=STORE_ERROR_MESSAGE,
            reference_message=REFERENCE_GENERIC_ERROR,
        )
        if result.requests:
            raise AssertionError(f"{label}: contacted the fixture")
        if not cursor.is_symlink() or os.readlink(cursor) != str(outside):
            raise AssertionError(f"{label}: cursor symlink was changed")
        if outside.read_bytes() != before_outside:
            raise AssertionError(f"{label}: symlink target bytes changed")
        after_tree = tree_state(cfg)
        expected = dict(before_tree)
        expected[LOCK_NAME] = ("file", b"", 0o600)
        if after_tree != expected:
            raise AssertionError(
                f"{label}: config tree mismatch: {after_tree!r} != {expected!r}"
            )
        _assert_lock_free_at(cfg / LOCK_NAME, label)

    def _symlink_lock() -> None:
        label = "symlink-lock"
        cfg = tc.root / "unsafe-lock-config"
        _write_cursor(cfg)
        outside = tc.root / "unsafe-lock-outside.lock"
        outside.write_bytes(b"ATT09_LOCK_SENTINEL")
        outside.chmod(0o600)
        lock = cfg / LOCK_NAME
        lock.symlink_to(outside)
        before_tree = tree_state(cfg)
        before_outside = outside.read_bytes()
        result = tc.run(
            forget_argv(tc, yes=True, json_output=True),
            extra_env=_config_env(tc, cfg),
        )
        _refuse(label, result, cfg, before_tree)
        if not lock.is_symlink() or os.readlink(lock) != str(outside):
            raise AssertionError(f"{label}: lock symlink was changed")
        if outside.read_bytes() != before_outside:
            raise AssertionError(f"{label}: lock symlink target bytes changed")

    def _cursor_directory() -> None:
        label = "cursor-directory"
        cfg = tc.root / "unsafe-dir-config"
        cfg.mkdir(parents=True, mode=0o700)
        cfg.chmod(0o700)
        cursor_dir = cfg / CURSOR_NAME
        cursor_dir.mkdir(mode=0o700)
        before_tree = tree_state(cfg)
        result = tc.run(
            forget_argv(tc, yes=True, json_output=True),
            extra_env=_config_env(tc, cfg),
        )
        _assert_forget_error(
            tc,
            result,
            label,
            classification=ASSERT_PARITY_MESSAGE_MAPPING,
            native_code="storage",
            native_message=STORE_ERROR_MESSAGE,
            reference_message=REFERENCE_GENERIC_ERROR,
        )
        if result.requests:
            raise AssertionError(f"{label}: contacted the fixture")
        if not cursor_dir.is_dir() or cursor_dir.is_symlink():
            raise AssertionError(f"{label}: non-regular cursor path was removed")
        after_tree = tree_state(cfg)
        expected = dict(before_tree)
        expected[LOCK_NAME] = ("file", b"", 0o600)
        if after_tree != expected:
            raise AssertionError(
                f"{label}: config tree mismatch: {after_tree!r} != {expected!r}"
            )
        _assert_lock_free_at(cfg / LOCK_NAME, label)

    _check("symlink-config-dir", _symlink_config_dir)
    _check("symlink-parent", _symlink_parent)
    _check("symlink-cursor", _symlink_cursor)
    _check("symlink-lock", _symlink_lock)
    _check("cursor-directory", _cursor_directory)

    if failures:
        raise AssertionError("ATT-09 unsafe path protections failed: " + " | ".join(failures))
    return {
        "assertion_classification": ASSERT_PARITY_MESSAGE_MAPPING,
        "parity": True,
        "message_mapping": (
            "native reports storage refusal; reference sanitizes path failures to Command failed."
        ),
        "checks": len(checks),
        "verified": checks,
        "requests": [],
    }


@case(
    "ATT-09-attempt-forget-cannot-decrypt",
    "learner attempt forget refuses a sealed cursor it cannot decrypt, preserving it (native) where the reference baseline deletes it",
    "ATT-09",
)
def att_09_attempt_forget_cannot_decrypt(tc: Any) -> dict[str, Any]:
    _cookies, secrets = seed_cookies(tc)
    cursor_path = _create_uncertain_start_cursor(tc)
    before = cursor_path.read_bytes()
    old_state = _decrypt_cursor(tc, cursor_path)
    before_tree = tree_state(tc.config)

    result = tc.run(
        forget_argv(tc, yes=True, json_output=True),
        passphrase=NEW_PASSPHRASE,
    )
    if tc.is_native:
        label = _assertion_label(tc, "cannot-decrypt", ASSERT_INTENTIONAL_DIVERGENCE)
        _assert_forget_error(
            tc,
            result,
            "cannot-decrypt",
            classification=ASSERT_INTENTIONAL_DIVERGENCE,
            native_code="storage",
            native_message=STORE_ERROR_MESSAGE,
            reference_message=REFERENCE_GENERIC_ERROR,
        )
        if result.requests:
            raise AssertionError(f"{label}: native contacted the fixture")
        if cursor_path.read_bytes() != before:
            raise AssertionError(f"{label}: undecryptable cursor bytes changed")
        if _decrypt_cursor(tc, cursor_path, passphrase=DEFAULT_PASSPHRASE) != old_state:
            raise AssertionError(f"{label}: undecryptable cursor state changed")
        if tree_state(tc.config) != before_tree:
            raise AssertionError(f"{label}: native config tree changed")
        return {
            "assertion_classification": ASSERT_INTENTIONAL_DIVERGENCE,
            "parity": False,
            "target_role": "native-protective-behavior",
            "divergence": (
                "native refuses storage and preserves an undecryptable sealed cursor; "
                "the reference baseline unlinks it without decrypting"
            ),
            "native_outcome": "storage-refusal-cursor-preserved",
            "requests": [],
            "cursor_preserved": True,
        }

    label = _assertion_label(tc, "cannot-decrypt", ASSERT_REFERENCE_BASELINE)
    expect_exit(result, 0, label)
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:400]!r}")
    data = parse_json_document(result.stdout)
    _assert_result_data(data, DELETED, label)
    if result.requests:
        raise AssertionError(f"{label}: reference contacted the fixture")
    if cursor_path.exists() or cursor_path.is_symlink():
        raise AssertionError(f"{label}: reference did not unlink the cursor")
    _assert_lock_free_at(tc.config / LOCK_NAME, label)
    expected_tree = {
        name: state for name, state in before_tree.items() if name != CURSOR_NAME
    }
    if tree_state(tc.config) != expected_tree:
        raise AssertionError(f"{label}: reference changed neighboring files")
    assert_no_secrets_in_result(result, secrets, label)
    return {
        "assertion_classification": ASSERT_REFERENCE_BASELINE,
        "parity": False,
        "target_role": "reference-hazard-baseline",
        "divergence": (
            "reference deletes a sealed cursor without decrypting it, even when the "
            "configured passphrase cannot open it; native intentionally refuses and preserves it"
        ),
        "reference_outcome": "deleted-undecryptable-cursor",
        "requests": [],
        "cursor_preserved": False,
    }


@case(
    "ATT-09-attempt-forget-corrupt-cursor",
    "learner attempt forget refuses a corrupt plaintext cursor, preserving it (native) where the reference baseline deletes it",
    "ATT-09",
)
def att_09_attempt_forget_corrupt_cursor(tc: Any) -> dict[str, Any]:
    if tc.config.exists():
        raise AssertionError("corrupt-setup: config path unexpectedly exists")
    tc.config.mkdir(parents=True, mode=0o700)
    tc.config.chmod(0o700)
    cursor_path = tc.config / CURSOR_NAME
    cursor_path.write_bytes(PLAINTEXT_CURSOR)
    cursor_path.chmod(0o600)
    before = cursor_path.read_bytes()
    before_tree = tree_state(tc.config)
    expected_with_lock = dict(before_tree)
    expected_with_lock[LOCK_NAME] = ("file", b"", 0o600)

    result = tc.run(forget_argv(tc, yes=True, json_output=True))
    if tc.is_native:
        label = _assertion_label(tc, "corrupt-cursor", ASSERT_INTENTIONAL_DIVERGENCE)
        _assert_forget_error(
            tc,
            result,
            "corrupt-cursor",
            classification=ASSERT_INTENTIONAL_DIVERGENCE,
            native_code="storage",
            native_message=STORE_ERROR_MESSAGE,
            reference_message=REFERENCE_GENERIC_ERROR,
        )
        if result.requests:
            raise AssertionError(f"{label}: native contacted the fixture")
        if cursor_path.read_bytes() != before:
            raise AssertionError(f"{label}: corrupt cursor bytes changed")
        if tree_state(tc.config) != expected_with_lock:
            raise AssertionError(f"{label}: native config tree mismatch")
        _assert_lock_free_at(tc.config / LOCK_NAME, label)
        return {
            "assertion_classification": ASSERT_INTENTIONAL_DIVERGENCE,
            "parity": False,
            "target_role": "native-protective-behavior",
            "divergence": (
                "native refuses storage and preserves a corrupt/plaintext cursor; "
                "the reference baseline unlinks it without reading it"
            ),
            "native_outcome": "storage-refusal-cursor-preserved",
            "requests": [],
            "cursor_preserved": True,
        }

    label = _assertion_label(tc, "corrupt-cursor", ASSERT_REFERENCE_BASELINE)
    expect_exit(result, 0, label)
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:400]!r}")
    data = parse_json_document(result.stdout)
    _assert_result_data(data, DELETED, label)
    if result.requests:
        raise AssertionError(f"{label}: reference contacted the fixture")
    if cursor_path.exists() or cursor_path.is_symlink():
        raise AssertionError(f"{label}: reference did not unlink the corrupt cursor")
    if tree_state(tc.config) != {LOCK_NAME: ("file", b"", 0o600)}:
        raise AssertionError(f"{label}: reference config tree mismatch")
    _assert_lock_free_at(tc.config / LOCK_NAME, label)
    return {
        "assertion_classification": ASSERT_REFERENCE_BASELINE,
        "parity": False,
        "target_role": "reference-hazard-baseline",
        "divergence": (
            "reference unlinks a corrupt plaintext cursor; native intentionally refuses "
            "and preserves it"
        ),
        "reference_outcome": "deleted-corrupt-cursor",
        "requests": [],
        "cursor_preserved": False,
    }


@case(
    "ATT-09-attempt-forget-no-key-source",
    "learner attempt forget refuses before creating a lock when no encryption key source is configured (parity on refusal, target message mapping)",
    "ATT-09",
)
def att_09_attempt_forget_no_key_source(tc: Any) -> dict[str, Any]:
    _cookies, _secrets = seed_cookies(tc)
    seed_cursor = _create_uncertain_start_cursor(tc)
    sealed = seed_cursor.read_bytes()
    cfg = tc.root / "nokey-config"
    cfg.mkdir(parents=True, mode=0o700)
    cfg.chmod(0o700)
    cursor_path = cfg / CURSOR_NAME
    cursor_path.write_bytes(sealed)
    cursor_path.chmod(0o600)
    before_tree = tree_state(cfg)

    result = tc.run(
        forget_argv(tc, yes=True, json_output=True),
        passphrase=None,
        extra_env=_config_env(tc, cfg),
    )
    _assert_forget_error(
        tc,
        result,
        "no-key",
        classification=ASSERT_PARITY_MESSAGE_MAPPING,
        native_code="storage",
        native_message=NO_KEY_MESSAGE,
        reference_message=REFERENCE_GENERIC_ERROR,
    )
    if result.requests:
        raise AssertionError("no-key: contacted the fixture")
    if cursor_path.read_bytes() != sealed:
        raise AssertionError("no-key: cursor bytes changed")
    if tree_state(cfg) != before_tree:
        raise AssertionError(
            f"no-key: config tree changed: {tree_state(cfg)!r} != {before_tree!r}"
        )
    return {
        "assertion_classification": ASSERT_PARITY_MESSAGE_MAPPING,
        "parity": True,
        "outcome": "storage-refusal-before-lock",
        "target_message_mapping": (
            "native reports the missing key source; reference sanitizes to Command failed."
        ),
        "requests": [],
        "cursor_preserved": True,
    }


@case(
    "ATT-09-attempt-forget-tty-confirmation",
    "learner attempt forget TTY confirmation: warning on stderr, empty default and n decline keep cursor, y accepts and deletes it, --yes skips prompt, all with clean JSON and no requests",
    "ATT-09",
)
def att_09_attempt_forget_tty_confirmation(tc: Any) -> dict[str, Any]:
    _cookies, secrets = seed_cookies(tc)
    cursor_path = _create_uncertain_start_cursor(tc)
    original = cursor_path.read_bytes()
    original_state = _decrypt_cursor(tc, cursor_path)
    before_tree = tree_state(tc.config)
    failures: list[str] = []
    checks: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            checks.append(label)

    def _assert_json_clean(result: Any, label: str) -> Any:
        if tc.is_native:
            if not result.stdout.startswith("{") or not result.stdout.endswith("}\n"):
                raise AssertionError(
                    f"{label}: native interactive stdout must start with JSON and end with one "
                    f"newline: {result.stdout[:300]!r}"
                )
        elif not result.stdout.startswith(" {\n") or not result.stdout.endswith("}\n"):
            raise AssertionError(
                f"{label}: reference interactive stdout must be one Click prompt space then "
                f"pretty JSON ending with a newline: {result.stdout[:300]!r}"
            )
        for marker in (FORGET_WARNING, FORGET_PROMPT, "[y/N]"):
            if marker in result.stdout:
                raise AssertionError(
                    f"{label}: confirmation prompt leaked into stdout: {result.stdout[:300]!r}"
                )
        return parse_json_document(result.stdout)

    def _assert_cursor_unchanged(label: str) -> None:
        if cursor_path.read_bytes() != original:
            raise AssertionError(f"{label}: cursor bytes changed")
        if _decrypt_cursor(tc, cursor_path) != original_state:
            raise AssertionError(f"{label}: cursor state changed")
        if tree_state(tc.config) != before_tree:
            raise AssertionError(f"{label}: config tree changed")

    def _decline(payload: str, tag: str) -> None:
        label = f"tty-decline-{tag}"
        result = run_scripted_tty(
            tc,
            forget_argv(tc, json_output=True),
            actions=[TtyAction(FORGET_PROMPT, payload, stream="stderr")],
            timeout=20.0,
        )
        expect_exit(result, 1, label)
        doc = _assert_json_clean(result, label)
        if tc.is_native:
            expected = {
                "ok": False,
                "error": {"code": "cancelled", "message": NEEDS_YES},
                "details": {"cancelled": True},
            }
            expected_stderr = f"{FORGET_PROMPT} {NEEDS_YES}\n"
        else:
            expected = {"cancelled": True}
            expected_stderr = f"{FORGET_PROMPT}{NEEDS_YES}\n"
        if doc != expected:
            raise AssertionError(f"{label}: cancel document mismatch: {doc!r} != {expected!r}")
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: interactive stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        if result.requests:
            raise AssertionError(f"{label}: contacted the fixture: {len(result.requests)}")
        assert_no_secrets_in_result(result, secrets, label)
        _assert_cursor_unchanged(label)

    def _accept() -> None:
        label = "tty-accept"
        result = run_scripted_tty(
            tc,
            forget_argv(tc, json_output=True),
            actions=[TtyAction(FORGET_PROMPT, "y\n", stream="stderr")],
            timeout=20.0,
        )
        data = parse_success(tc, result, label)
        _assert_result_data(data, DELETED, label)
        _assert_json_clean(result, label)
        expected_stderr = (
            f"{FORGET_PROMPT} " if tc.is_native else FORGET_PROMPT
        )
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: interactive stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        if result.requests:
            raise AssertionError(f"{label}: contacted the fixture: {len(result.requests)}")
        if cursor_path.exists() or cursor_path.is_symlink():
            raise AssertionError(f"{label}: accepted forget did not delete the cursor")
        expected_tree = {
            name: state for name, state in before_tree.items() if name != CURSOR_NAME
        }
        if tree_state(tc.config) != expected_tree:
            raise AssertionError(f"{label}: config tree changed unexpectedly")
        _assert_lock_free_at(tc.config / LOCK_NAME, label)
        assert_no_secrets_in_result(result, secrets, label)

    def _yes_on_tty() -> None:
        label = "tty-yes-skips-prompt"
        cursor_path.write_bytes(original)
        cursor_path.chmod(0o600)
        reset_state = _decrypt_cursor(tc, cursor_path)
        if reset_state != original_state or tree_state(tc.config) != before_tree:
            raise AssertionError(f"{label}: cursor reset failed")
        result = run_scripted_tty(
            tc,
            forget_argv(tc, yes=True, json_output=True),
            timeout=20.0,
        )
        data = parse_success(tc, result, label)
        _assert_result_data(data, DELETED, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:400]!r}")
        for marker in (FORGET_WARNING, FORGET_PROMPT, "[y/N]"):
            if marker in result.stdout:
                raise AssertionError(f"{label}: prompt leaked into stdout")
        if result.requests:
            raise AssertionError(f"{label}: contacted the fixture: {len(result.requests)}")
        if cursor_path.exists() or cursor_path.is_symlink():
            raise AssertionError(f"{label}: --yes did not delete the cursor")
        expected_tree = {
            name: state for name, state in before_tree.items() if name != CURSOR_NAME
        }
        if tree_state(tc.config) != expected_tree:
            raise AssertionError(f"{label}: config tree changed unexpectedly")
        _assert_lock_free_at(tc.config / LOCK_NAME, label)
        assert_no_secrets_in_result(result, secrets, label)

    _check("tty-decline-empty-default", lambda: _decline("\n", "empty-default"))
    _check("tty-decline-n", lambda: _decline("n\n", "n"))
    _check("tty-accept", _accept)
    _check("tty-yes-skips-prompt", _yes_on_tty)

    if failures:
        raise AssertionError("ATT-09 TTY confirmation failed: " + " | ".join(failures))
    assert_no_secrets_in_config(tc, secrets)
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "checks": len(checks),
        "verified": checks,
        "warning": FORGET_WARNING,
        "requests": [],
    }
