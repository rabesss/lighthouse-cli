"""Differential confirmation, JSON, dry-run and graded opt-in matrix (ATT-12, ATT-19)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from auth_parity.harness import parse_json_document
from read_parity.support import expect_exit
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    DRY_RUN_START,
    WHOAMI_PATH,
    _assertion_label,
    _decrypt_cursor,
    start_argv,
)
from write_parity.cases_attempt_answer import (
    ANSWERS_MESSAGE,
    _answer_args,
    _assert_answer_error,
)
from write_parity.cases_attempt_forget import forget_argv
from write_parity.cases_attempt_guard import (
    CURSOR_SENTINEL,
    LOOKALIKE_CONFIG,
    LOOKALIKE_ENV,
)
from write_parity.cases_attempt_navigation import (
    ANSWERED,
    LEARNER_BUTTONS,
    NEXT_BUTTON,
    NEXT_POST,
    PREVIOUS_BUTTON,
    SECOND,
    _assert_page_success,
    _install_nav_routes,
    _nav_args,
    _nav_body,
    _set_page_two,
)
from write_parity.cases_attempt_page import (
    NOT_OPEN_MESSAGE,
    _goself_route,
    _page_route,
    _rewrite_cursor,
    _start_cursor,
)
from write_parity.support import (
    USAGE_MESSAGE,
    TtyAction,
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    expect_exit,
    parse_success,
    run_scripted_tty,
    seed_cookies,
    tree_state,
)

CASES, case = case_registry()

COURSE_ID = 10
QUIZ_ID = 20
CURSOR_NAME = "learner-10-20.json"
NEEDS_YES = "Operation cancelled. Use --yes for non-interactive quiz attempt changes."
NEEDS_OPT_IN = (
    "Refusing to change a graded attempt without --allow-real-graded-attempt. "
    "Pass --allow-real-graded-attempt to confirm this remote write."
)
OPTION_LABEL = (
    "--allow-real-graded-attempt Required opt-in for a real graded attempt change."
)
READ_LEAVES = ("page", "verify", "status", "images")
WRITE_LEAVES = ("start", "answer", "next", "previous", "submit")
COMMAND_ORDER = (
    "start",
    "page",
    "answer",
    "next",
    "previous",
    "images",
    "submit",
    "verify",
    "forget",
    "status",
)
NEXT_PROMPT = "Run attempt next for course 10, quiz 20? [y/N]:"
PREVIOUS_PROMPT = "Run attempt previous for course 10, quiz 20? [y/N]:"
ANSWER_PROMPT = "Run attempt answer for course 10, quiz 20? [y/N]:"
SUBMIT_PROMPT = (
    "Submit your attempt at quiz 20 in course 10? "
    "A submitted attempt is final and graded. [y/N]:"
)
CANCELLED_DETAILS = {"cancelled": True}
EMPTY_STATUS = {
    "mode": "learner",
    "status": "absent",
    "course_id": COURSE_ID,
    "quiz_id": QUIZ_ID,
}
FORGOTTEN_ABSENT = {
    "mode": "learner",
    "course_id": COURSE_ID,
    "quiz_id": QUIZ_ID,
    "forgotten": False,
}
INVALID_OPT_IN_TOKENS = (
    "--allow-real-graded-attempt=true",
    "--allow-real-graded-attempt=1",
    "--allow-real-graded",
)


def _empty_config(tc: Any, name: str) -> Path:
    path = tc.root / name
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def _config_env(tc: Any, path: Path) -> dict[str, str]:
    return {tc.env_name("CONFIG_DIR"): str(path)}


def _non_lock_state(root: Path) -> dict[str, tuple[Any, ...]]:
    return {
        name: state for name, state in tree_state(root).items() if not name.endswith(".lock")
    }


def _assert_clean(
    tc: Any,
    result: Any,
    label: str,
    *,
    config_before: dict[str, tuple[Any, ...]] | None = None,
) -> None:
    if result.requests:
        raise AssertionError(f"{label}: unexpected fixture requests: {len(result.requests)}")
    assert_no_secrets_in_result(result, {}, label)
    if config_before is not None and tree_state(tc.config) != config_before:
        raise AssertionError(f"{label}: config tree changed")


def _assert_usage(
    tc: Any,
    result: Any,
    label: str,
    *,
    json_mode: bool,
    forbidden: tuple[str, ...] = (),
) -> None:
    doc = parse_json_document(result.stdout) if json_mode else None
    if tc.is_native:
        if json_mode:
            expect_exit(result, 1, label)
            expected = {"ok": False, "error": {"code": "usage", "message": USAGE_MESSAGE}}
        else:
            expect_exit(result, 2, label)
            expected = None
            if result.stdout != "":
                raise AssertionError(f"{label}: human usage wrote stdout")
        if json_mode and doc != expected:
            raise AssertionError(f"{label}: native usage JSON mismatch: {doc!r}")
    else:
        if json_mode:
            expect_exit(result, 1, label)
            expected = {"error": USAGE_MESSAGE}
        else:
            expect_exit(result, 2, label)
            expected = None
            if result.stdout != "":
                raise AssertionError(f"{label}: human usage wrote stdout")
        if json_mode and doc != expected:
            raise AssertionError(f"{label}: reference usage JSON mismatch: {doc!r}")
    if "Usage:" not in result.stderr or USAGE_MESSAGE not in result.stderr:
        raise AssertionError(f"{label}: stderr lacks sanitized usage: {result.stderr[:400]!r}")
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError(f"{label}: usage error leaked a traceback")
    for token in forbidden:
        if token in result.stdout or token in result.stderr:
            raise AssertionError(f"{label}: rejected token {token!r} leaked")
    assert_no_secrets_in_result(result, {}, label)


def _assert_cancelled_doc(
    tc: Any,
    result: Any,
    label: str,
    *,
    json_mode: bool,
) -> None:
    expect_exit(result, 1, label)
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError(f"{label}: cancellation leaked a traceback")
    if json_mode:
        doc = parse_json_document(result.stdout)
        expected = (
            {
                "ok": False,
                "error": {"code": "cancelled", "message": NEEDS_YES},
                "details": CANCELLED_DETAILS,
            }
            if tc.is_native
            else CANCELLED_DETAILS
        )
        if doc != expected:
            raise AssertionError(f"{label}: cancel document mismatch: {doc!r} != {expected!r}")
    elif result.stdout != "":
        raise AssertionError(
            f"{label}: expected empty human stdout, got {result.stdout[:300]!r}"
        )
    if result.stderr != NEEDS_YES + "\n":
        raise AssertionError(f"{label}: stderr mismatch: {result.stderr[:400]!r}")


def _assert_gate_refusal(
    tc: Any,
    result: Any,
    label: str,
    *,
    json_mode: bool,
) -> None:
    expect_exit(result, 1, label)
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError(f"{label}: gate refusal leaked a traceback")
    if json_mode:
        doc = parse_json_document(result.stdout)
        expected = {
            "ok": False,
            "error": {"code": "refused", "message": NEEDS_OPT_IN},
        }
        if doc != expected:
            raise AssertionError(f"{label}: refusal document mismatch: {doc!r} != {expected!r}")
    elif result.stdout != "":
        raise AssertionError(f"{label}: expected empty human stdout, got {result.stdout[:300]!r}")
    if result.stderr != NEEDS_OPT_IN + "\n":
        raise AssertionError(f"{label}: stderr mismatch: {result.stderr[:400]!r}")


PROMPT_MARKERS = (
    "[y/N]",
    "Start or continue your attempt",
    "Run attempt next for course",
    "Run attempt previous for course",
    "Run attempt answer for course",
    "Submit your attempt",
)


def _assert_no_prompt(result: Any, label: str) -> None:
    for marker in (*PROMPT_MARKERS, NEEDS_YES):
        if marker in result.stdout or marker in result.stderr:
            raise AssertionError(f"{label}: unexpected confirmation prompt {marker!r}")


def _assert_tty_json_clean(tc: Any, result: Any, label: str) -> Any:
    if tc.is_native:
        if not result.stdout.startswith("{") or not result.stdout.endswith("}\n"):
            raise AssertionError(
                f"{label}: native interactive stdout must start directly with JSON and end "
                f"with one newline: {result.stdout[:300]!r}"
            )
    elif not result.stdout.startswith(" {\n") or not result.stdout.endswith("}\n"):
        raise AssertionError(
            f"{label}: reference interactive stdout must be one Click prompt space then "
            f"pretty JSON ending with a newline: {result.stdout[:300]!r}"
        )
    for marker in PROMPT_MARKERS:
        if marker in result.stdout:
            raise AssertionError(
                f"{label}: confirmation prompt leaked into stdout: {result.stdout[:300]!r}"
            )
    return parse_json_document(result.stdout)


def _write_base_args(tc: Any, leaf: str) -> list[str]:
    if leaf == "answer":
        return [
            "student",
            "attempt",
            "answer",
            str(COURSE_ID),
            str(QUIZ_ID),
            "--answers",
            '{"101": "o2"}',
        ]
    if leaf in ("start", "next", "previous"):
        return ["student", "attempt", leaf, str(COURSE_ID), str(QUIZ_ID)]
    if leaf == "submit":
        return [
            "student",
            "attempt",
            "submit",
            str(COURSE_ID),
            str(QUIZ_ID),
            "--allow-unanswered",
        ]
    raise AssertionError(f"not a write leaf: {leaf}")


def _dry_run_args(tc: Any, leaf: str, *, json_output: bool) -> list[str]:
    if leaf == "start":
        return start_argv(tc, dry_run=True, json_output=json_output)
    if leaf == "answer":
        argv = [
            "student",
            "attempt",
            "answer",
            str(COURSE_ID),
            str(QUIZ_ID),
            "--answers",
            '{"101": "o2", "102": ["o13", "o11"], "103": ["four", "six"]}',
            "--next",
            "--allow-unanswered",
            "--dry-run",
        ]
        if json_output:
            argv.append("--json")
        return argv
    if leaf == "next":
        return _nav_args(
            tc,
            "next",
            yes=False,
            dry_run=True,
            json_output=json_output,
            allow_unanswered=True,
            allow_real=False,
        )
    if leaf == "previous":
        return _nav_args(
            tc,
            "previous",
            yes=False,
            dry_run=True,
            json_output=json_output,
            allow_real=False,
        )
    if leaf == "submit":
        argv = [
            "student",
            "attempt",
            "submit",
            str(COURSE_ID),
            str(QUIZ_ID),
            "--allow-unanswered",
            "--dry-run",
        ]
        if json_output:
            argv.append("--json")
        return argv
    raise AssertionError(f"no dry-run for leaf: {leaf}")


def _dry_run_doc(leaf: str) -> dict[str, Any]:
    if leaf == "start":
        return dict(DRY_RUN_START)
    if leaf == "answer":
        return {
            "mode": "learner",
            "operation": "answer",
            "course_id": COURSE_ID,
            "quiz_id": QUIZ_ID,
            "dry_run": True,
            "options": {
                "answers": {
                    "101": "o2",
                    "102": ["o13", "o11"],
                    "103": ["four", "six"],
                },
                "advance": True,
                "allow_unanswered": True,
            },
        }
    if leaf == "next":
        return {
            "mode": "learner",
            "operation": "next",
            "course_id": COURSE_ID,
            "quiz_id": QUIZ_ID,
            "dry_run": True,
            "options": {"allow_unanswered": True},
        }
    if leaf == "previous":
        return {
            "mode": "learner",
            "operation": "previous",
            "course_id": COURSE_ID,
            "quiz_id": QUIZ_ID,
            "dry_run": True,
            "options": {},
        }
    if leaf == "submit":
        return {
            "mode": "learner",
            "operation": "submit",
            "course_id": COURSE_ID,
            "quiz_id": QUIZ_ID,
            "dry_run": True,
            "options": {"allow_unanswered": True},
        }
    raise AssertionError(f"no dry-run doc for leaf: {leaf}")


def _listed_commands(text: str) -> set[str]:
    found: set[str] = set()
    in_commands = False
    for line in text.splitlines():
        if line.strip() == "Commands:":
            in_commands = True
            continue
        if not in_commands:
            continue
        match = re.match(r"^\s{2}(\S+)\s{2,}\S", line)
        if match:
            found.add(match.group(1))
            continue
        if in_commands and line.strip() and not line.startswith(" "):
            break
        if in_commands and line.startswith("Options:"):
            break
    return found


@case(
    "ATT-12-attempt-cli-help-json-matrix",
    "student attempt CLI command listings, every leaf help/flag surface and --json acceptance",
    "ATT-12",
)
def att_12_attempt_cli_help_json_matrix(tc: Any) -> dict[str, Any]:
    config_before = tree_state(tc.config)
    failures: list[str] = []
    checks: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            checks.append(label)

    def _listing() -> None:
        root = tc.run(["--help"])
        expect_exit(root, 0, "root-help")
        if root.stderr != "":
            raise AssertionError(f"root-help: unexpected stderr: {root.stderr[:300]!r}")
        if "student" not in root.stdout:
            raise AssertionError("root-help: student group is not listed")
        _assert_clean(tc, root, "root-help", config_before=config_before)

        student = tc.run(["student", "--help"])
        expect_exit(student, 0, "student-help")
        if student.stderr != "":
            raise AssertionError(f"student-help: unexpected stderr: {student.stderr[:300]!r}")
        if "attempt" not in student.stdout:
            raise AssertionError("student-help: attempt group is not listed")
        _assert_clean(tc, student, "student-help", config_before=config_before)

        parent = tc.run(["student", "attempt", "--help"])
        expect_exit(parent, 0, "attempt-help")
        if parent.stderr != "":
            raise AssertionError(f"attempt-help: unexpected stderr: {parent.stderr[:300]!r}")
        listed = _listed_commands(parent.stdout)
        missing = [leaf for leaf in COMMAND_ORDER if leaf not in listed]
        if missing:
            raise AssertionError(f"attempt-help: missing commands {missing!r} in {sorted(listed)!r}")
        _assert_clean(tc, parent, "attempt-help", config_before=config_before)

    def _leaf_help(leaf: str) -> None:
        label = f"{leaf}-help"
        result = tc.run(["student", "attempt", leaf, "--help"])
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
        flat = " ".join(result.stdout.split())
        for token in ("Usage:", f"student attempt {leaf}", "--json", "--help"):
            if token not in result.stdout and token not in flat:
                raise AssertionError(f"{label}: help lacks {token!r}: {result.stdout[:500]!r}")
        if leaf in READ_LEAVES:
            for forbidden in (
                "--yes",
                "--dry-run",
                "--allow-real-graded-attempt",
                "--allow-unanswered",
            ):
                if forbidden in result.stdout:
                    raise AssertionError(f"{label}: read leaf lists {forbidden}")
            if leaf == "images":
                for token in ("--question", "--dir"):
                    if token not in result.stdout:
                        raise AssertionError(f"{label}: images help lacks {token}")
        elif leaf == "forget":
            if "--yes" not in result.stdout:
                raise AssertionError(f"{label}: forget help lacks --yes")
            for forbidden in (
                "--dry-run",
                "--allow-real-graded-attempt",
                "--allow-unanswered",
            ):
                if forbidden in result.stdout:
                    raise AssertionError(f"{label}: forget help lists {forbidden}")
        else:
            for token in ("--yes", "--dry-run"):
                if token not in result.stdout:
                    raise AssertionError(f"{label}: write help lacks {token}")
            if leaf == "answer":
                for token in ("--answers", "--next", "--allow-unanswered"):
                    if token not in result.stdout:
                        raise AssertionError(f"{label}: answer help lacks {token}")
            elif leaf == "next":
                if "--allow-unanswered" not in result.stdout:
                    raise AssertionError(f"{label}: next help lacks --allow-unanswered")
            elif leaf == "previous" and "--allow-unanswered" in result.stdout:
                raise AssertionError(f"{label}: previous help lists --allow-unanswered")
            elif leaf == "submit" and "--allow-unanswered" not in result.stdout:
                raise AssertionError(f"{label}: submit help lacks --allow-unanswered")
            if tc.is_native:
                if OPTION_LABEL not in flat or "graded" not in flat.lower():
                    raise AssertionError(
                        f"{label}: native write help lacks graded opt-in label: "
                        f"{result.stdout[:700]!r}"
                    )
            elif "--allow-real-graded-attempt" in result.stdout:
                raise AssertionError(f"{label}: reference help lists native opt-in")
        _assert_clean(tc, result, label, config_before=config_before)

    def _leaf_json(leaf: str) -> None:
        label = f"{leaf}-json"
        if leaf in WRITE_LEAVES:
            empty = _empty_config(tc, f"leaf-json-{leaf}")
            baseline = tree_state(empty)
            result = tc.run(
                _dry_run_args(tc, leaf, json_output=True),
                passphrase=None,
                extra_env=_config_env(tc, empty),
            )
            expect_exit(result, 0, label)
            if result.stderr != "":
                raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
            data = parse_success(tc, result, label)
            if data != _dry_run_doc(leaf):
                raise AssertionError(f"{label}: JSON mismatch: {data!r}")
            if result.requests:
                raise AssertionError(f"{label}: JSON dry-run contacted the fixture")
            if tree_state(empty) != baseline:
                raise AssertionError(f"{label}: dry-run touched the config directory")
            _assert_clean(tc, result, label)
            return
        empty = _empty_config(tc, f"leaf-json-{leaf}")
        if leaf == "forget":
            argv = forget_argv(tc, yes=True, json_output=True)
        else:
            argv = ["student", "attempt", leaf, str(COURSE_ID), str(QUIZ_ID), "--json"]
        result = tc.run(argv, extra_env=_config_env(tc, empty))
        if leaf == "status":
            expect_exit(result, 0, label)
            data = parse_success(tc, result, label)
            if data != EMPTY_STATUS:
                raise AssertionError(f"{label}: status JSON mismatch: {data!r}")
            if result.stderr != "":
                raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
        elif leaf == "forget":
            expect_exit(result, 0, label)
            data = parse_success(tc, result, label)
            if data != FORGOTTEN_ABSENT:
                raise AssertionError(f"{label}: forget JSON mismatch: {data!r}")
            if result.stderr != "":
                raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
        else:
            _assert_answer_error(tc, result, label, NOT_OPEN_MESSAGE, code="refused")
        if result.requests:
            raise AssertionError(f"{label}: local leaf JSON contacted the fixture")
        if (empty / CURSOR_NAME).exists():
            raise AssertionError(f"{label}: leaf JSON created a cursor")
        _assert_clean(tc, result, label)

    _check("command-listings", _listing)
    for leaf in COMMAND_ORDER:
        _check(f"{leaf}-help", lambda leaf=leaf: _leaf_help(leaf))
    for leaf in COMMAND_ORDER:
        _check(f"{leaf}-json", lambda leaf=leaf: _leaf_json(leaf))

    if tree_state(tc.config) != config_before:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("ATT-12 CLI help/JSON matrix failed: " + " | ".join(failures))
    return {"checks": len(checks), "verified": checks, "commands": list(COMMAND_ORDER)}


@case(
    "ATT-12-attempt-write-dry-run-matrix",
    "write-command dry-run plans parse options and never prompt, open credentials, write config or contact the fixture",
    "ATT-12",
    "ATT-19",
)
def att_12_attempt_write_dry_run_matrix(tc: Any) -> dict[str, Any]:
    config_before = tree_state(tc.config)
    failures: list[str] = []
    checks: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            checks.append(label)

    def _dry(leaf: str, *, json_output: bool, tty: bool) -> None:
        label = f"{leaf}-dry-run-{'json' if json_output else 'human'}-{'tty' if tty else 'pipe'}"
        empty = _empty_config(tc, f"dry-{label}")
        baseline = tree_state(empty)
        argv = _dry_run_args(tc, leaf, json_output=json_output)
        env = _config_env(tc, empty)
        if tty:
            result = run_scripted_tty(
                tc,
                argv,
                passphrase=None,
                extra_env=env,
                timeout=15.0,
            )
        else:
            result = tc.run(argv, passphrase=None, extra_env=env)
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
        _assert_no_prompt(result, label)
        if json_output:
            data = parse_success(tc, result, label)
        else:
            try:
                data = json.loads(result.stdout)
            except json.JSONDecodeError as exc:
                raise AssertionError(
                    f"{label}: human dry-run is not JSON: {exc}: {result.stdout[:300]!r}"
                ) from None
        if data != _dry_run_doc(leaf):
            raise AssertionError(f"{label}: dry-run plan mismatch: {data!r}")
        if result.requests:
            raise AssertionError(f"{label}: dry-run contacted the fixture")
        if tree_state(empty) != baseline:
            raise AssertionError(f"{label}: dry-run changed the config directory")
        if (empty / CURSOR_NAME).exists():
            raise AssertionError(f"{label}: dry-run created a cursor")
        _assert_clean(tc, result, label)

    for write_leaf in WRITE_LEAVES:
        _check(f"{write_leaf}-dry-json", lambda leaf=write_leaf: _dry(leaf, json_output=True, tty=False))
        _check(
            f"{write_leaf}-dry-human",
            lambda leaf=write_leaf: _dry(leaf, json_output=False, tty=False),
        )
        _check(f"{write_leaf}-dry-tty", lambda leaf=write_leaf: _dry(leaf, json_output=True, tty=True))

    if tree_state(tc.config) != config_before:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("ATT-12 dry-run matrix failed: " + " | ".join(failures))
    return {"checks": len(checks), "verified": checks, "options_parsed": True}


@case(
    "ATT-12-attempt-read-local-exception-matrix",
    "read commands need no confirmation, reject write-only flags, and local forget works without the graded opt-in",
    "ATT-12",
    "ATT-19",
)
def att_12_attempt_read_local_exception_matrix(tc: Any) -> dict[str, Any]:
    config_before = tree_state(tc.config)
    failures: list[str] = []
    checks: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            checks.append(label)

    def _read_flags(leaf: str) -> None:
        for flag in ("--yes", "--dry-run", "--allow-real-graded-attempt"):
            label = f"{leaf}-reject-{flag.lstrip('-')}"
            result = tc.run(
                ["student", "attempt", leaf, str(COURSE_ID), str(QUIZ_ID), flag, "--json"]
            )
            _assert_usage(tc, result, label, json_mode=True, forbidden=(flag,))
            _assert_clean(tc, result, label, config_before=config_before)
        label = f"{leaf}-reject-write-flag-human"
        human = tc.run(
            ["student", "attempt", leaf, str(COURSE_ID), str(QUIZ_ID), "--yes"]
        )
        _assert_usage(tc, human, label, json_mode=False)
        _assert_clean(tc, human, label, config_before=config_before)

    def _read_tty(leaf: str) -> None:
        label = f"{leaf}-tty-no-confirm"
        empty = _empty_config(tc, f"read-tty-{leaf}")
        argv = ["student", "attempt", leaf, str(COURSE_ID), str(QUIZ_ID), "--json"]
        result = run_scripted_tty(
            tc,
            argv,
            extra_env=_config_env(tc, empty),
            timeout=15.0,
        )
        if leaf == "status":
            expect_exit(result, 0, label)
            if result.stderr != "":
                raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
            data = parse_success(tc, result, label)
            if data != EMPTY_STATUS:
                raise AssertionError(f"{label}: status document mismatch: {data!r}")
        else:
            expect_exit(result, 1, label)
            _assert_answer_error(tc, result, label, NOT_OPEN_MESSAGE, code="refused")
            if result.stderr != NOT_OPEN_MESSAGE + "\n":
                raise AssertionError(f"{label}: stderr mismatch: {result.stderr[:300]!r}")
        if result.requests:
            raise AssertionError(f"{label}: read command contacted the fixture")
        if (empty / CURSOR_NAME).exists():
            raise AssertionError(f"{label}: read command created a cursor")
        _assert_no_prompt(result, label)
        _assert_clean(tc, result, label)

    def _forget_local() -> None:
        label = "forget-local-without-opt-in"
        empty = _empty_config(tc, "forget-local")
        result = tc.run(
            forget_argv(tc, yes=True, json_output=True),
            extra_env=_config_env(tc, empty),
        )
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
        data = parse_success(tc, result, label)
        if data != FORGOTTEN_ABSENT:
            raise AssertionError(f"{label}: forget local document mismatch: {data!r}")
        if result.requests:
            raise AssertionError(f"{label}: local forget contacted the fixture")
        if (empty / CURSOR_NAME).exists():
            raise AssertionError(f"{label}: forget created a cursor")
        _assert_clean(tc, result, label)
        for flag in ("--dry-run", "--allow-real-graded-attempt"):
            tag = f"forget-reject-{flag.lstrip('-')}"
            rejected = tc.run(forget_argv(tc, yes=True, json_output=True, extra=(flag,)))
            _assert_usage(tc, rejected, tag, json_mode=True, forbidden=(flag,))
            _assert_clean(tc, rejected, tag, config_before=config_before)

    for read_leaf in READ_LEAVES:
        _check(f"{read_leaf}-flags", lambda leaf=read_leaf: _read_flags(leaf))
        _check(f"{read_leaf}-tty", lambda leaf=read_leaf: _read_tty(leaf))
    _check("forget-local", _forget_local)

    if tree_state(tc.config) != config_before:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("ATT-12 read/local exception failed: " + " | ".join(failures))
    return {"checks": len(checks), "verified": checks}


@case(
    "ATT-12-attempt-answer-cancel-and-malformed-matrix",
    "answer cancellation in human/JSON form needs no credentials, and malformed answers fail before any prompt or request",
    "ATT-12",
)
def att_12_attempt_answer_cancel_and_malformed_matrix(tc: Any) -> dict[str, Any]:
    config_before = tree_state(tc.config)
    failures: list[str] = []
    checks: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            checks.append(label)

    def _cancel(*, json_output: bool) -> None:
        label = f"answer-cancel-{'json' if json_output else 'human'}"
        empty = _empty_config(tc, label)
        baseline = tree_state(empty)
        argv = _answer_args(tc, '{"101": "o2"}', json_output=json_output, allow_real=False)
        result = tc.run(argv, passphrase=None, extra_env=_config_env(tc, empty))
        _assert_cancelled_doc(tc, result, label, json_mode=json_output)
        if result.requests:
            raise AssertionError(f"{label}: cancelled answer contacted the fixture")
        if tree_state(empty) != baseline:
            raise AssertionError(f"{label}: cancellation touched config/key state")
        _assert_clean(tc, result, label)

    def _malformed(*, json_output: bool, tty: bool) -> None:
        label = (
            f"answer-malformed-{'json' if json_output else 'human'}-"
            f"{'tty' if tty else 'pipe'}"
        )
        empty = _empty_config(tc, label)
        baseline = tree_state(empty)
        argv = _answer_args(
            tc,
            '{"101": 2}',
            json_output=json_output,
            allow_real=False,
        )
        env = _config_env(tc, empty)
        if tty:
            result = run_scripted_tty(
                tc,
                argv,
                passphrase=None,
                extra_env=env,
                timeout=15.0,
            )
        else:
            result = tc.run(argv, passphrase=None, extra_env=env)
        if json_output:
            _assert_answer_error(tc, result, label, ANSWERS_MESSAGE, code="validation")
            raw = '{"101": 2}'
            if raw in result.stdout or raw in result.stderr:
                raise AssertionError(f"{label}: rejected answer text leaked")
            if tty:
                _assert_no_prompt(result, label)
                if result.stdout.startswith(" {\n"):
                    raise AssertionError(f"{label}: validation failure had an interactive prompt space")
        else:
            expect_exit(result, 1, label)
            if result.stdout != "":
                raise AssertionError(
                    f"{label}: expected empty human stdout, got {result.stdout[:300]!r}"
                )
            if ANSWERS_MESSAGE not in result.stderr:
                raise AssertionError(f"{label}: stderr lacks validation message: {result.stderr[:300]!r}")
            if "Traceback" in result.stderr or '{"101": 2}' in result.stderr:
                raise AssertionError(f"{label}: malformed stderr: {result.stderr[:300]!r}")
            if tty:
                _assert_no_prompt(result, label)
        if result.requests:
            raise AssertionError(f"{label}: malformed answer contacted the fixture")
        if tree_state(empty) != baseline:
            raise AssertionError(f"{label}: malformed answer touched config/key state")
        _assert_clean(tc, result, label)

    _check("cancel-json", lambda: _cancel(json_output=True))
    _check("cancel-human", lambda: _cancel(json_output=False))
    _check("malformed-json-tty", lambda: _malformed(json_output=True, tty=True))
    _check("malformed-human-pipe", lambda: _malformed(json_output=False, tty=False))

    if tree_state(tc.config) != config_before:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("ATT-12 answer cancel/malformed failed: " + " | ".join(failures))
    return {"checks": len(checks), "verified": checks}


@case(
    "ATT-12-attempt-answer-tty-decline-human",
    "answer TTY confirmation appears on stderr and a declined human run exits cleanly without requests or cursor writes",
    "ATT-12",
)
def att_12_attempt_answer_tty_decline_human(tc: Any) -> dict[str, Any]:
    label = "answer-tty-human-decline"
    empty = _empty_config(tc, "answer-tty-human")
    baseline = tree_state(empty)
    argv = _answer_args(
        tc,
        '{"101": "o2"}',
        json_output=False,
        allow_real=True,
    )
    result = run_scripted_tty(
        tc,
        argv,
        passphrase=None,
        extra_env=_config_env(tc, empty),
        actions=[TtyAction(ANSWER_PROMPT, "n\n", stream="stderr")],
        timeout=20.0,
    )
    expect_exit(result, 1, label)
    expected_stdout = "" if tc.is_native else " "
    if result.stdout != expected_stdout:
        raise AssertionError(
            f"{label}: human decline stdout mismatch: {result.stdout!r} != {expected_stdout!r}"
        )
    expected_stderr = (
        f"{ANSWER_PROMPT} {NEEDS_YES}\n" if tc.is_native else f"{ANSWER_PROMPT}{NEEDS_YES}\n"
    )
    if result.stderr != expected_stderr:
        raise AssertionError(
            f"{label}: stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
        )
    if result.requests:
        raise AssertionError(f"{label}: declined answer contacted the fixture")
    if tree_state(empty) != baseline:
        raise AssertionError(f"{label}: declined answer touched config/key state")
    _assert_clean(tc, result, label)
    return {"prompt": ANSWER_PROMPT, "stderr": expected_stderr}


@case(
    "ATT-12-attempt-next-tty-confirmation",
    "next TTY confirmation prompts on stderr, declines without writes, and accepts to perform the page change",
    "ATT-12",
)
def att_12_attempt_next_tty_confirmation(tc: Any) -> dict[str, Any]:
    failures: list[str] = []
    checks: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            checks.append(label)

    def _decline(payload: str, tag: str) -> None:
        label = f"next-tty-decline-{tag}"
        empty = _empty_config(tc, f"next-decline-{tag}")
        result = run_scripted_tty(
            tc,
            _nav_args(tc, "next", yes=False, json_output=True, allow_real=True),
            passphrase=None,
            extra_env=_config_env(tc, empty),
            actions=[TtyAction(NEXT_PROMPT, payload, stream="stderr")],
            timeout=20.0,
        )
        expect_exit(result, 1, label)
        doc = _assert_tty_json_clean(tc, result, label)
        expected_doc = (
            {
                "ok": False,
                "error": {"code": "cancelled", "message": NEEDS_YES},
                "details": CANCELLED_DETAILS,
            }
            if tc.is_native
            else CANCELLED_DETAILS
        )
        if doc != expected_doc:
            raise AssertionError(f"{label}: cancel document mismatch: {doc!r}")
        expected_stderr = (
            f"{NEXT_PROMPT} {NEEDS_YES}\n" if tc.is_native else f"{NEXT_PROMPT}{NEEDS_YES}\n"
        )
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        if result.requests:
            raise AssertionError(f"{label}: declined next contacted the fixture")
        if tree_state(empty) != {}:
            raise AssertionError(f"{label}: declined next touched config/key state")
        _assert_clean(tc, result, label)

    def _accept() -> None:
        label = "next-tty-accept"
        path, cookies, secrets, _ = _start_cursor(tc)
        current = _nav_body(ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON)
        target = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
        _install_nav_routes(tc, current, target, target_page=2)
        result = run_scripted_tty(
            tc,
            _nav_args(tc, "next", yes=False, json_output=True, allow_real=True),
            actions=[TtyAction(NEXT_PROMPT, "y\n", stream="stderr")],
            timeout=30.0,
        )
        data = parse_success(tc, result, label)
        _assert_tty_json_clean(tc, result, label)
        _assert_page_success(tc, data, label, page=2, has_next=False, has_previous=True)
        expected_stderr = f"{NEXT_PROMPT} " if tc.is_native else NEXT_PROMPT
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", _page_route(1, 30)),
                ("POST", NEXT_POST),
                ("GET", _goself_route(2, "0")),
            ],
            label,
            cookies=cookies,
        )
        state = _decrypt_cursor(tc, path)
        if state.get("page") != 2 or state.get("status") != "active":
            raise AssertionError(f"{label}: accepted next did not commit page two: {state!r}")
        if state.get("operation") is not None:
            raise AssertionError(f"{label}: accepted next left an operation pending: {state!r}")
        assert_no_secrets_in_result(result, secrets, label)

    _check("decline-empty", lambda: _decline("\n", "empty"))
    _check("decline-n", lambda: _decline("n\n", "n"))
    _check("accept", _accept)

    if failures:
        raise AssertionError("ATT-12 next TTY confirmation failed: " + " | ".join(failures))
    return {"checks": len(checks), "verified": checks, "prompt": NEXT_PROMPT}


@case(
    "ATT-12-attempt-previous-tty-confirmation",
    "previous TTY confirmation prompts on stderr, declines without writes, and accepts to perform the page change",
    "ATT-12",
)
def att_12_attempt_previous_tty_confirmation(tc: Any) -> dict[str, Any]:
    failures: list[str] = []
    checks: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            checks.append(label)

    def _decline(payload: str, tag: str) -> None:
        label = f"previous-tty-decline-{tag}"
        empty = _empty_config(tc, f"previous-decline-{tag}")
        result = run_scripted_tty(
            tc,
            _nav_args(tc, "previous", yes=False, json_output=True, allow_real=True),
            passphrase=None,
            extra_env=_config_env(tc, empty),
            actions=[TtyAction(PREVIOUS_PROMPT, payload, stream="stderr")],
            timeout=20.0,
        )
        expect_exit(result, 1, label)
        doc = _assert_tty_json_clean(tc, result, label)
        expected_doc = (
            {
                "ok": False,
                "error": {"code": "cancelled", "message": NEEDS_YES},
                "details": CANCELLED_DETAILS,
            }
            if tc.is_native
            else CANCELLED_DETAILS
        )
        if doc != expected_doc:
            raise AssertionError(f"{label}: cancel document mismatch: {doc!r}")
        expected_stderr = (
            f"{PREVIOUS_PROMPT} {NEEDS_YES}\n"
            if tc.is_native
            else f"{PREVIOUS_PROMPT}{NEEDS_YES}\n"
        )
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        if result.requests:
            raise AssertionError(f"{label}: declined previous contacted the fixture")
        if tree_state(empty) != {}:
            raise AssertionError(f"{label}: declined previous touched config/key state")
        _assert_clean(tc, result, label)

    def _accept() -> None:
        label = "previous-tty-accept"
        path, cookies, secrets, _ = _start_cursor(tc)
        _rewrite_cursor(tc, path, _set_page_two)
        current = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
        target = _nav_body(ANSWERED, page=1, extra=LEARNER_BUTTONS + NEXT_BUTTON)
        _install_nav_routes(tc, current, target, target_page=1)
        result = run_scripted_tty(
            tc,
            _nav_args(tc, "previous", yes=False, json_output=True, allow_real=True),
            actions=[TtyAction(PREVIOUS_PROMPT, "y\n", stream="stderr")],
            timeout=30.0,
        )
        data = parse_success(tc, result, label)
        _assert_tty_json_clean(tc, result, label)
        _assert_page_success(tc, data, label, page=1, has_next=True, has_previous=False)
        expected_stderr = f"{PREVIOUS_PROMPT} " if tc.is_native else PREVIOUS_PROMPT
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", _goself_route(2, "0")),
                ("POST", NEXT_POST),
                ("GET", _goself_route(1, "1")),
            ],
            label,
            cookies=cookies,
        )
        state = _decrypt_cursor(tc, path)
        if state.get("page") != 1 or state.get("status") != "active":
            raise AssertionError(f"{label}: accepted previous did not commit page one: {state!r}")
        if state.get("operation") is not None:
            raise AssertionError(f"{label}: accepted previous left an operation pending: {state!r}")
        assert_no_secrets_in_result(result, secrets, label)

    _check("decline-empty", lambda: _decline("\n", "empty"))
    _check("decline-n", lambda: _decline("n\n", "n"))
    _check("accept", _accept)

    if failures:
        raise AssertionError("ATT-12 previous TTY confirmation failed: " + " | ".join(failures))
    return {"checks": len(checks), "verified": checks, "prompt": PREVIOUS_PROMPT}


@case(
    "ATT-12-attempt-submit-confirmation-matrix",
    "submit cancels non-TTY before opt-in/credentials, prompts on stderr naming final graded risk, declines without writes, and accepts or --yes proceeds",
    "ATT-12",
)
def att_12_attempt_submit_confirmation_matrix(tc: Any) -> dict[str, Any]:
    config_before = tree_state(tc.config)
    failures: list[str] = []
    checks: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            checks.append(label)

    def _no_prompt_markers(result: Any, label: str) -> None:
        for marker in PROMPT_MARKERS[:2] + (PROMPT_MARKERS[-1],):
            if marker in result.stdout or marker in result.stderr:
                raise AssertionError(f"{label}: unexpected confirmation prompt {marker!r}")

    def _cancel(*, json_output: bool) -> None:
        label = f"submit-cancel-{'json' if json_output else 'human'}"
        empty = _empty_config(tc, label)
        baseline = tree_state(empty)
        argv = ["student", "attempt", "submit", str(COURSE_ID), str(QUIZ_ID)]
        if json_output:
            argv.append("--json")
        result = tc.run(argv, passphrase=None, extra_env=_config_env(tc, empty))
        _assert_cancelled_doc(tc, result, label, json_mode=json_output)
        _no_prompt_markers(result, label)
        if result.requests:
            raise AssertionError(f"{label}: cancelled submit contacted the fixture")
        if tree_state(empty) != baseline:
            raise AssertionError(f"{label}: cancellation touched config/key state")
        _assert_clean(tc, result, label)

    def _dry_default(*, json_output: bool) -> None:
        label = f"submit-dry-default-{'json' if json_output else 'human'}"
        empty = _empty_config(tc, label)
        baseline = tree_state(empty)
        argv = [
            "student",
            "attempt",
            "submit",
            str(COURSE_ID),
            str(QUIZ_ID),
            "--dry-run",
        ]
        if json_output:
            argv.append("--json")
        result = tc.run(argv, passphrase=None, extra_env=_config_env(tc, empty))
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
        expected = {
            "mode": "learner",
            "operation": "submit",
            "course_id": COURSE_ID,
            "quiz_id": QUIZ_ID,
            "dry_run": True,
            "options": {"allow_unanswered": False},
        }
        data = parse_success(tc, result, label) if json_output else json.loads(result.stdout)
        if data != expected:
            raise AssertionError(f"{label}: dry-run plan mismatch: {data!r}")
        _assert_no_prompt(result, label)
        if result.requests:
            raise AssertionError(f"{label}: dry-run contacted the fixture")
        if tree_state(empty) != baseline:
            raise AssertionError(f"{label}: dry-run touched config/key state")
        _assert_clean(tc, result, label)

    def _tty_decline_json(payload: str, tag: str) -> None:
        label = f"submit-tty-decline-{tag}-json"
        empty = _empty_config(tc, f"submit-decline-{tag}")
        baseline = tree_state(empty)
        argv = [
            "student",
            "attempt",
            "submit",
            str(COURSE_ID),
            str(QUIZ_ID),
            "--json",
        ]
        if tc.is_native:
            argv.append("--allow-real-graded-attempt")
        result = run_scripted_tty(
            tc,
            argv,
            passphrase=None,
            extra_env=_config_env(tc, empty),
            actions=[TtyAction(SUBMIT_PROMPT, payload, stream="stderr")],
            timeout=20.0,
        )
        expect_exit(result, 1, label)
        doc = _assert_tty_json_clean(tc, result, label)
        expected_doc = (
            {
                "ok": False,
                "error": {"code": "cancelled", "message": NEEDS_YES},
                "details": CANCELLED_DETAILS,
            }
            if tc.is_native
            else CANCELLED_DETAILS
        )
        if doc != expected_doc:
            raise AssertionError(f"{label}: cancel document mismatch: {doc!r}")
        expected_stderr = (
            f"{SUBMIT_PROMPT} {NEEDS_YES}\n"
            if tc.is_native
            else f"{SUBMIT_PROMPT}{NEEDS_YES}\n"
        )
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        if result.requests:
            raise AssertionError(f"{label}: declined submit contacted the fixture")
        if tree_state(empty) != baseline:
            raise AssertionError(f"{label}: declined submit touched config/key state")
        _assert_clean(tc, result, label)

    def _tty_decline_human() -> None:
        label = "submit-tty-decline-human"
        empty = _empty_config(tc, "submit-decline-human")
        baseline = tree_state(empty)
        argv = [
            "student",
            "attempt",
            "submit",
            str(COURSE_ID),
            str(QUIZ_ID),
        ]
        if tc.is_native:
            argv.append("--allow-real-graded-attempt")
        result = run_scripted_tty(
            tc,
            argv,
            passphrase=None,
            extra_env=_config_env(tc, empty),
            actions=[TtyAction(SUBMIT_PROMPT, "n\n", stream="stderr")],
            timeout=20.0,
        )
        expect_exit(result, 1, label)
        expected_stdout = "" if tc.is_native else " "
        if result.stdout != expected_stdout:
            raise AssertionError(
                f"{label}: human decline stdout mismatch: {result.stdout!r} != {expected_stdout!r}"
            )
        expected_stderr = (
            f"{SUBMIT_PROMPT} {NEEDS_YES}\n"
            if tc.is_native
            else f"{SUBMIT_PROMPT}{NEEDS_YES}\n"
        )
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        if result.requests:
            raise AssertionError(f"{label}: declined submit contacted the fixture")
        if tree_state(empty) != baseline:
            raise AssertionError(f"{label}: declined submit touched config/key state")
        _assert_clean(tc, result, label)

    def _tty_accept_reaches_execution() -> None:
        label = "submit-tty-accept-local-refusal"
        empty = _empty_config(tc, "submit-accept")
        argv = [
            "student",
            "attempt",
            "submit",
            str(COURSE_ID),
            str(QUIZ_ID),
            "--allow-unanswered",
            "--json",
        ]
        if tc.is_native:
            argv.append("--allow-real-graded-attempt")
        result = run_scripted_tty(
            tc,
            argv,
            extra_env=_config_env(tc, empty),
            actions=[TtyAction(SUBMIT_PROMPT, "y\n", stream="stderr")],
            timeout=20.0,
        )
        expect_exit(result, 1, label)
        doc = _assert_tty_json_clean(tc, result, label)
        if tc.is_native:
            error = doc.get("error") if isinstance(doc, dict) else None
            if (
                not isinstance(doc, dict)
                or doc.get("ok") is not False
                or not isinstance(error, dict)
                or error.get("code") != "refused"
                or error.get("message") != NOT_OPEN_MESSAGE
            ):
                raise AssertionError(f"{label}: native error envelope mismatch: {doc!r}")
        elif (
            not isinstance(doc, dict)
            or doc.get("error") != NOT_OPEN_MESSAGE
            or doc.get("mode") != "learner"
            or doc.get("course_id") != COURSE_ID
            or doc.get("quiz_id") != QUIZ_ID
        ):
            raise AssertionError(f"{label}: reference error envelope mismatch: {doc!r}")
        expected_stderr = (
            f"{SUBMIT_PROMPT} {NOT_OPEN_MESSAGE}\n"
            if tc.is_native
            else f"{SUBMIT_PROMPT}{NOT_OPEN_MESSAGE}\n"
        )
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: accepted stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        if result.requests:
            raise AssertionError(f"{label}: local absent-attempt refusal contacted the fixture")
        if (empty / CURSOR_NAME).exists():
            raise AssertionError(f"{label}: accepted submit created a cursor")
        assert_no_secrets_in_result(result, {}, label)

    def _yes_without_prompt() -> None:
        label = "submit-yes-no-prompt"
        empty = _empty_config(tc, "submit-yes")
        argv = [
            "student",
            "attempt",
            "submit",
            str(COURSE_ID),
            str(QUIZ_ID),
            "--allow-unanswered",
            "--yes",
            "--json",
        ]
        if tc.is_native:
            argv.append("--allow-real-graded-attempt")
        result = tc.run(argv, extra_env=_config_env(tc, empty))
        _assert_answer_error(tc, result, label, NOT_OPEN_MESSAGE, code="refused")
        _no_prompt_markers(result, label)
        if NEEDS_YES in result.stderr:
            raise AssertionError(f"{label}: --yes submit reported cancellation")
        if result.requests:
            raise AssertionError(f"{label}: local absent-attempt refusal contacted the fixture")
        if (empty / CURSOR_NAME).exists():
            raise AssertionError(f"{label}: --yes submit created a cursor")
        assert_no_secrets_in_result(result, {}, label)

    _check("cancel-json", lambda: _cancel(json_output=True))
    _check("cancel-human", lambda: _cancel(json_output=False))
    _check("dry-default-json", lambda: _dry_default(json_output=True))
    _check("dry-default-human", lambda: _dry_default(json_output=False))
    _check("decline-empty-json", lambda: _tty_decline_json("\n", "empty"))
    _check("decline-n-json", lambda: _tty_decline_json("n\n", "n"))
    _check("decline-human", _tty_decline_human)
    _check("accept", _tty_accept_reaches_execution)
    _check("yes-no-prompt", _yes_without_prompt)

    if tree_state(tc.config) != config_before:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("ATT-12 submit confirmation failed: " + " | ".join(failures))
    return {"checks": len(checks), "verified": checks, "prompt": SUBMIT_PROMPT}


@case(
    "ATT-19-attempt-write-opt-in-gate-matrix",
    "answer/next/previous/submit graded opt-in gate refuses before credentials, network or cursor mutation and labels graded writes in help",
    "ATT-19",
)
def att_19_attempt_write_opt_in_gate_matrix(tc: Any) -> dict[str, Any]:
    _cookies, secrets = seed_cookies(tc)
    config_before_no_locks = {
        name: state
        for name, state in tree_state(tc.config).items()
        if not name.endswith(".lock")
    }
    failures: list[str] = []
    checks: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            outcome = fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        else:
            if outcome is not False:
                checks.append(label)

    def _label(leaf: str, suffix: str) -> str:
        return f"{leaf}-{suffix}"

    def _help_labels() -> None:
        if not tc.is_native:
            for leaf in WRITE_LEAVES:
                label = _label(leaf, "reference-help-no-optin")
                result = tc.run(["student", "attempt", leaf, "--help"])
                expect_exit(result, 0, label)
                if result.stderr != "":
                    raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
                if "--allow-real-graded-attempt" in result.stdout:
                    raise AssertionError(f"{label}: reference lists native opt-in")
                if result.requests:
                    raise AssertionError(f"{label}: help contacted the fixture")
                if _non_lock_state(tc.config) != config_before_no_locks:
                    raise AssertionError(f"{label}: help changed config")
            return False
        for leaf in WRITE_LEAVES:
            label = _label(leaf, "native-help-graded-label")
            result = tc.run(["student", "attempt", leaf, "--help"])
            expect_exit(result, 0, label)
            if result.stderr != "":
                raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:300]!r}")
            flat = " ".join(result.stdout.split())
            if "--allow-real-graded-attempt" not in result.stdout:
                raise AssertionError(f"{label}: help lacks opt-in")
            if OPTION_LABEL not in flat or "graded" not in flat.lower():
                raise AssertionError(f"{label}: help lacks graded opt-in label: {result.stdout[:700]!r}")
            if result.requests:
                raise AssertionError(f"{label}: help contacted the fixture")
            if _non_lock_state(tc.config) != config_before_no_locks:
                raise AssertionError(f"{label}: help changed config")

    def _lookalike_env_config(leaf: str) -> None:
        if not tc.is_native:
            return False
        for json_mode in (True, False):
            label = _label(leaf, f"gate-lookalikes-{'json' if json_mode else 'human'}")
            work = _empty_config(tc, f"gate-lookalikes-{leaf}-{'json' if json_mode else 'human'}")
            (work / tc.cookie_file_name).write_bytes(tc.cookie_file.read_bytes())
            (work / tc.cookie_file_name).chmod(0o600)
            (work / CURSOR_NAME).write_text(CURSOR_SENTINEL, encoding="utf-8")
            (work / CURSOR_NAME).chmod(0o600)
            for name in ("config.json", "course-config.json"):
                (work / name).write_text(json.dumps(LOOKALIKE_CONFIG), encoding="utf-8")
                (work / name).chmod(0o600)
            before = tree_state(work)
            argv = _write_base_args(tc, leaf) + ["--yes"]
            if json_mode:
                argv.append("--json")
            extra_env: dict[str, str | None] = dict(LOOKALIKE_ENV)
            extra_env.update(_config_env(tc, work))
            result = tc.run(argv, extra_env=extra_env)
            _assert_gate_refusal(tc, result, label, json_mode=json_mode)
            if result.requests:
                raise AssertionError(f"{label}: missing opt-in contacted the fixture")
            if tree_state(work) != before:
                raise AssertionError(f"{label}: lookalike config/cursor/session changed")
            if (work / CURSOR_NAME).read_text(encoding="utf-8") != CURSOR_SENTINEL:
                raise AssertionError(f"{label}: cursor sentinel changed")
            assert_no_secrets_in_result(result, secrets, label)

    def _gate_before_credentials(leaf: str) -> None:
        if not tc.is_native:
            return False
        label = _label(leaf, "gate-empty-config-no-key")
        empty = _empty_config(tc, f"gate-empty-{leaf}")
        baseline = tree_state(empty)
        argv = _write_base_args(tc, leaf) + ["--yes", "--json"]
        result = tc.run(
            argv,
            passphrase=None,
            extra_env=_config_env(tc, empty),
        )
        _assert_gate_refusal(tc, result, label, json_mode=True)
        if result.requests:
            raise AssertionError(f"{label}: missing opt-in contacted the fixture")
        if tree_state(empty) != baseline:
            raise AssertionError(f"{label}: gate touched credential/config state")
        assert_no_secrets_in_result(result, secrets, label)

    def _gate_before_prompt(leaf: str) -> None:
        if not tc.is_native:
            return False
        label = _label(leaf, "gate-tty-before-prompt")
        empty = _empty_config(tc, f"gate-tty-{leaf}")
        baseline = tree_state(empty)
        argv = _write_base_args(tc, leaf) + ["--json"]
        result = run_scripted_tty(
            tc,
            argv,
            passphrase=None,
            extra_env=_config_env(tc, empty),
            timeout=15.0,
        )
        _assert_gate_refusal(tc, result, label, json_mode=True)
        if result.stdout.startswith(" {\n"):
            raise AssertionError(f"{label}: reference prompt space appeared before TTY refusal")
        _assert_no_prompt(result, label)
        if result.requests:
            raise AssertionError(f"{label}: TTY gate refusal contacted the fixture")
        if tree_state(empty) != baseline:
            raise AssertionError(f"{label}: TTY gate refusal touched credential/config state")
        assert_no_secrets_in_result(result, secrets, label)

    def _malformed_opt_in(leaf: str) -> None:
        for token in INVALID_OPT_IN_TOKENS:
            label = _label(leaf, f"malformed-optin-{token.lstrip('-')}")
            result = tc.run(_write_base_args(tc, leaf) + ["--yes", "--json", token])
            _assert_usage(tc, result, label, json_mode=True, forbidden=(token,))
            if result.requests:
                raise AssertionError(f"{label}: malformed opt-in contacted the fixture")
            if _non_lock_state(tc.config) != config_before_no_locks:
                raise AssertionError(f"{label}: malformed opt-in changed config")

    def _opt_in_passes_gate(leaf: str) -> None:
        label = _label(leaf, "opt-in-reaches-local-no-attempt")
        empty = _empty_config(tc, f"opt-in-pass-{leaf}")
        argv = _write_base_args(tc, leaf) + ["--yes", "--json"]
        if tc.is_native:
            argv.append("--allow-real-graded-attempt")
        result = tc.run(argv, extra_env=_config_env(tc, empty))
        _assert_answer_error(tc, result, label, NOT_OPEN_MESSAGE, code="refused")
        if result.stderr != NOT_OPEN_MESSAGE + "\n":
            raise AssertionError(f"{label}: stderr mismatch: {result.stderr[:300]!r}")
        if result.requests:
            raise AssertionError(f"{label}: local absent-attempt failure contacted the fixture")
        if (empty / CURSOR_NAME).exists():
            raise AssertionError(f"{label}: opt-in run created a cursor")
        assert_no_secrets_in_result(result, secrets, label)

    _check("help-graded-labels", _help_labels)
    for leaf in ("answer", "next", "previous", "submit"):
        _check(
            f"{leaf}-gate-lookalikes",
            lambda leaf=leaf: _lookalike_env_config(leaf),
        )
        _check(
            f"{leaf}-gate-before-credentials",
            lambda leaf=leaf: _gate_before_credentials(leaf),
        )
        _check(
            f"{leaf}-gate-before-prompt",
            lambda leaf=leaf: _gate_before_prompt(leaf),
        )
        _check(
            f"{leaf}-malformed-opt-in",
            lambda leaf=leaf: _malformed_opt_in(leaf),
        )
        _check(
            f"{leaf}-opt-in-passes-gate",
            lambda leaf=leaf: _opt_in_passes_gate(leaf),
        )

    if _non_lock_state(tc.config) != config_before_no_locks:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("ATT-19 write opt-in gate failed: " + " | ".join(failures))
    return {"checks": len(checks), "verified": checks, "needs_opt_in": NEEDS_OPT_IN}
