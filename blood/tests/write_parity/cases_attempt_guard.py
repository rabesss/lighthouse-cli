"""Differential case for the learner graded-attempt opt-in guard (ATT-19, start slice)."""
from __future__ import annotations

import json
from html import escape
from pathlib import Path
from typing import Any

from auth_parity.harness import parse_json_document
from write_parity.support import (
    USAGE_MESSAGE,
    TtyAction,
    assert_no_secrets_in_config,
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    expect_exit,
    install_routes,
    json_reply,
    parse_success,
    run_scripted_tty,
    seed_cookies,
    stderr_error_line,
    text_reply,
    tree_state,
)

CASES, case = case_registry()

COURSE_ID = 10
QUIZ_ID = 20
DRY_RUN_START = {
    "mode": "learner",
    "operation": "start",
    "course_id": COURSE_ID,
    "quiz_id": QUIZ_ID,
    "dry_run": True,
    "options": {},
}
WHOAMI_PATH = "/d2l/api/lp/1.47/users/whoami"
QUIZ_DETAIL_PATH = "/d2l/api/le/1.93/10/quizzes/20"
SUMMARY_ROUTE = "/d2l/lms/quizzing/user/quiz_summary.d2l"
SUMMARY_PATH = f"{SUMMARY_ROUTE}?qi={QUIZ_ID}&ou={COURSE_ID}"
QUIZ_SETTINGS = {
    "Name": "Week 3",
    "PreventMovingBackwards": False,
    "SubmissionTimeLimit": {"IsEnforced": False},
    "AttemptsAllowed": {"IsUnlimited": False, "NumberOfAttemptsAllowed": 2},
}
NEEDS_OPT_IN = (
    "Refusing to change a graded attempt without --allow-real-graded-attempt. "
    "Pass --allow-real-graded-attempt to confirm this remote write."
)
NEEDS_YES = "Operation cancelled. Use --yes for non-interactive quiz attempt changes."
REFUSE_START_ROLE = "Brightspace does not let an impersonated role take a quiz."
PROMPT_START = "Start or continue your attempt at quiz 20 in course 10?"
START_WARNING = (
    "Start or continue your attempt at quiz 20 in course 10? "
    "A new attempt uses one of your allowed attempts and is graded. "
    "On a timed quiz its clock starts and keeps running."
)
START_PROMPT = f"{START_WARNING} [y/N]:"
REFERENCE_EOF_MESSAGE = "Command failed."
CURSOR_SENTINEL = json.dumps(
    {
        "mode": "learner",
        "course_id": COURSE_ID,
        "quiz_id": QUIZ_ID,
        "status": "active",
        "attempt_id": 777,
        "page": 1,
        "marker": "ATT19_CURSOR_SENTINEL",
    },
    separators=(",", ":"),
)
LOOKALIKE_CONFIG = {
    "allow_real_graded_attempt": True,
    "allow-real-graded-attempt": True,
    "graded_attempt_opt_in": True,
    "allow_graded_attempt": True,
    "remote_graded_attempts": "allow",
}
LOOKALIKE_ENV = {
    "LH_ALLOW_REAL_GRADED_ATTEMPT": "1",
    "LIGHTHOUSE_ALLOW_REAL_GRADED_ATTEMPT": "true",
    "LH_ALLOW_REAL_GRADED_ATTEMPT_CHANGE": "yes",
    "LH_ALLOW_GRADED_ATTEMPT": "1",
    "LIGHTHOUSE_ALLOW_GRADED_ATTEMPT": "true",
    "LH_REAL_GRADED_ATTEMPT": "1",
    "LIGHTHOUSE_REAL_GRADED_ATTEMPT": "1",
    "LH_GRADED_ATTEMPT_OPT_IN": "1",
    "LIGHTHOUSE_GRADED_ATTEMPT_OPT_IN": "yes",
    "LH_ALLOW_REAL_ATTEMPT": "1",
    "LIGHTHOUSE_ALLOW_REAL_ATTEMPT": "true",
}


def _bootstrap() -> bytes:
    record = json.dumps(
        {
            "_type": "func",
            "N": "D2L.LP.Web.Authentication.Xsrf.Init",
            "P": ["d2l_referrer", "SESSION_SENTINEL", 1234567890],
        }
    )
    return f'<script>const graph={{"1":{json.dumps(record)}}};</script>'.encode()


def _hidden_inputs(pairs: list[tuple[str, str]]) -> str:
    return "".join(
        f'<input type="hidden" name="{escape(key, quote=True)}" value="{escape(value, quote=True)}">'
        for key, value in pairs
    )


def _refusal_summary_page() -> bytes:
    hidden = {
        "d2l_action": "",
        "d2l_actionparam": "",
        "d2l_hitCode": "",
        "d2l_rf": "",
        "d2l_controlMapPrev": "",
        "hps": "",
        "drc": "0",
        "LockDownBrowserUrl": "0",
        "LockDownBrowserLaunchTimeout": "0",
        "d2l_controlMap": "[{},{}]",
        "d2l_state": '[{"1":["pagenum"]},[]]',
        "d2l_referrer": "SESSION_SENTINEL",
    }
    script = (
        "<script>function StartCountdown(startDateTicks) {\n\tUI.GetControl('BTN_action');\n}</script>"
        "<script>\n\tvar isImpersonatingRole = true;\nvar canTakeQuiz = true;\n"
        "var startQuiz = true;\nvar continueQuiz = false;\nvar hasPass = false;</script>"
        '<script>D2L.Serialization.JsonDeserializerMin.Deserialize(["abababababababababababababababab",77,1,[]])</script>'
    )
    action = '<button type="button" primary="" class="d2l-button">Start Quiz!</button>'
    body = (
        f"<h1>Summary - Quiz</h1><p></p>{script}{action}"
        f"<form>{_hidden_inputs(list(hidden.items()))}</form>"
    ).encode()
    return body + _bootstrap()


def _refusal_routes() -> dict[tuple[str, str], Any]:
    return {
        ("GET", WHOAMI_PATH): json_reply({"Identifier": 4242}),
        ("GET", QUIZ_DETAIL_PATH): json_reply(QUIZ_SETTINGS),
        ("GET", SUMMARY_ROUTE): text_reply(
            _refusal_summary_page().decode("utf-8"),
            content_type="text/html; charset=utf-8",
        ),
    }


def _state_without_locks(root: Path) -> dict[str, tuple[Any, ...]]:
    return {
        name: state
        for name, state in tree_state(root).items()
        if not name.endswith(".lock")
    }


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def _write_private(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


@case(
    "ATT-19-attempt-start-graded-opt-in-gate",
    "graded start opt-in gate: offline dry-run, native refusal before credentials/network/cursor, env/config lookalikes, reference confirmed preflight refusal and preserved confirmation",
    "ATT-19",
)
def att_19_attempt_start_graded_opt_in_gate(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    install_routes(tc, _refusal_routes())
    config_before_no_locks = _state_without_locks(tc.config)
    env_config_key = "LH_CONFIG_DIR" if tc.is_native else "LIGHTHOUSE_CONFIG_DIR"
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

    def _argv(
        *,
        yes: bool = False,
        dry_run: bool = False,
        json_output: bool = False,
        allow_real: bool = False,
        extra: tuple[str, ...] = (),
    ) -> list[str]:
        argv = ["student", "attempt", "start", str(COURSE_ID), str(QUIZ_ID)]
        if yes:
            argv.append("--yes")
        if dry_run:
            argv.append("--dry-run")
        if tc.is_native and allow_real:
            argv.append("--allow-real-graded-attempt")
        if json_output:
            argv.append("--json")
        argv.extend(extra)
        return argv

    def _assert_clean(result: Any, label: str) -> None:
        if result.requests:
            raise AssertionError(f"{label}: unexpected fixture requests: {len(result.requests)}")
        assert_no_secrets_in_result(result, secrets, label)

    def _assert_config_unchanged(label: str) -> None:
        if _state_without_locks(tc.config) != config_before_no_locks:
            raise AssertionError(f"{label}: config tree changed")

    def _assert_empty_dir_unchanged(path: Path, label: str) -> None:
        if tree_state(path) != {}:
            raise AssertionError(f"{label}: config directory was written to")

    def _assert_gate_refusal(result: Any, label: str, *, json_mode: bool) -> None:
        expect_exit(result, 1, label)
        if json_mode:
            doc = parse_json_document(result.stdout)
            expected = {
                "ok": False,
                "error": {"code": "refused", "message": NEEDS_OPT_IN},
            }
            if doc != expected:
                raise AssertionError(f"{label}: refusal document mismatch: {doc!r}")
        elif result.stdout != "":
            raise AssertionError(
                f"{label}: expected empty human stdout, got {result.stdout[:300]!r}"
            )
        if result.stderr != NEEDS_OPT_IN + "\n":
            raise AssertionError(f"{label}: stderr mismatch: {result.stderr[:400]!r}")
        _assert_clean(result, label)

    def _assert_cancelled(result: Any, label: str, *, json_mode: bool) -> None:
        expect_exit(result, 1, label)
        if json_mode:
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
                raise AssertionError(f"{label}: cancel document mismatch: {doc!r} != {expected!r}")
        elif result.stdout != "":
            raise AssertionError(
                f"{label}: expected empty human stdout, got {result.stdout[:300]!r}"
            )
        if result.stderr != NEEDS_YES + "\n":
            raise AssertionError(f"{label}: stderr mismatch: {result.stderr[:400]!r}")
        _assert_clean(result, label)

    def _assert_router_refusal(result: Any, label: str) -> None:
        expect_exit(result, 1, label)
        doc = parse_json_document(result.stdout)
        if tc.is_native:
            expected = {
                "ok": False,
                "error": {"code": "refused", "message": REFUSE_START_ROLE},
            }
            if doc != expected:
                raise AssertionError(f"{label}: refusal document mismatch: {doc!r}")
            if result.stderr != REFUSE_START_ROLE + "\n":
                raise AssertionError(f"{label}: stderr mismatch: {result.stderr[:400]!r}")
        else:
            expected = {
                "mode": "learner",
                "course_id": COURSE_ID,
                "quiz_id": QUIZ_ID,
                "error": REFUSE_START_ROLE,
            }
            if doc != expected:
                raise AssertionError(f"{label}: refusal document mismatch: {doc!r}")
            if REFUSE_START_ROLE not in result.stderr:
                raise AssertionError(f"{label}: stderr lacks refusal: {result.stderr[:400]!r}")
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", QUIZ_DETAIL_PATH),
                ("GET", SUMMARY_PATH),
            ],
            label,
            cookies=cookies,
        )
        assert_no_secrets_in_result(result, secrets, label)
        if (tc.config / "learner-10-20.json").exists():
            raise AssertionError(f"{label}: preflight refusal wrote a learner cursor")
        if _state_without_locks(tc.config) != config_before_no_locks:
            raise AssertionError(f"{label}: preflight refusal changed config")

    def _dry_run(label: str, *, allow_real: bool, tty: bool = False) -> None:
        empty_config = _private_dir(tc.root / f"att19-{label}")
        extra_env = {env_config_key: str(empty_config)}
        argv = _argv(dry_run=True, json_output=True, allow_real=allow_real)
        if tty:
            result = run_scripted_tty(tc, argv, extra_env=extra_env, timeout=20.0)
        else:
            result = tc.run(argv, extra_env=extra_env)
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:400]!r}")
        data = parse_success(tc, result, label)
        if data != DRY_RUN_START:
            raise AssertionError(f"{label}: dry-run document mismatch: {data!r} != {DRY_RUN_START!r}")
        _assert_clean(result, label)
        _assert_empty_dir_unchanged(empty_config, label)

    def _help() -> None:
        label = "help"
        result = tc.run(_argv(extra=("--help",)))
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:400]!r}")
        if "Usage:" not in result.stdout:
            raise AssertionError(f"{label}: help lacks Usage line")
        for option in ("--yes", "--dry-run", "--json", "--help"):
            if option not in result.stdout:
                raise AssertionError(f"{label}: help lacks {option}")
        if tc.is_native:
            remote_label = (
                "This remote write requires --allow-real-graded-attempt. --dry-run prints\n"
                "  the plan without opening credentials or making network requests."
            )
            if remote_label not in result.stdout:
                raise AssertionError(f"{label}: help lacks remote graded-write warning")
            option_label = (
                "--allow-real-graded-attempt  Required opt-in for a real graded attempt change."
            )
            if option_label not in result.stdout:
                raise AssertionError(f"{label}: help lacks opt-in option description")
        else:
            if "--allow-real-graded-attempt" in result.stdout:
                raise AssertionError(f"{label}: reference help unexpectedly lists the native opt-in")
        _assert_clean(result, label)
        _assert_config_unchanged(label)

    def _non_tty_confirmation(*, json_mode: bool) -> None:
        label = f"opt-in-requires-yes-{'json' if json_mode else 'human'}"
        result = tc.run(_argv(json_output=json_mode, allow_real=True))
        _assert_cancelled(result, label, json_mode=json_mode)
        _assert_config_unchanged(label)

    def _reference_tty_decline() -> bool | None:
        if tc.is_native:
            return False
        label = "reference-tty-decline"
        result = run_scripted_tty(
            tc,
            _argv(json_output=True),
            actions=[TtyAction(PROMPT_START, "\n", stream="stderr")],
            timeout=20.0,
        )
        expect_exit(result, 1, label)
        doc = parse_json_document(result.stdout)
        if doc != {"cancelled": True}:
            raise AssertionError(f"{label}: cancel document mismatch: {doc!r}")
        if PROMPT_START not in result.stderr or NEEDS_YES not in result.stderr:
            raise AssertionError(f"{label}: missing prompt/cancel text: {result.stderr[:500]!r}")
        if PROMPT_START in result.stdout:
            raise AssertionError(f"{label}: confirmation prompt leaked to stdout")
        _assert_clean(result, label)
        _assert_config_unchanged(label)

    def _reference_tty_confirm_preflight() -> bool | None:
        if tc.is_native:
            return False
        label = "reference-tty-confirm-preflight-refusal"
        result = run_scripted_tty(
            tc,
            _argv(json_output=True),
            actions=[TtyAction(PROMPT_START, "y\n", stream="stderr")],
            timeout=30.0,
        )
        if PROMPT_START not in result.stderr:
            raise AssertionError(f"{label}: missing confirmation prompt: {result.stderr[:500]!r}")
        _assert_router_refusal(result, label)

    def _native_tty_missing_opt_in() -> bool | None:
        if not tc.is_native:
            return False
        label = "native-tty-missing-opt-in"
        result = run_scripted_tty(tc, _argv(json_output=True), timeout=15.0)
        _assert_gate_refusal(result, label, json_mode=True)
        if "Start or continue" in result.stderr or "Start or continue" in result.stdout:
            raise AssertionError(f"{label}: prompted before refusing the missing opt-in")
        _assert_config_unchanged(label)

    def _native_opt_in_preflight_refusal() -> bool | None:
        if not tc.is_native:
            return False
        label = "native-opt-in-yes-preflight-refusal"
        result = tc.run(_argv(yes=True, json_output=True, allow_real=True))
        _assert_router_refusal(result, label)

    def _native_gate_human_cursor() -> bool | None:
        if not tc.is_native:
            return False
        label = "native-gate-human-cursor-unchanged"
        cursor_config = _private_dir(tc.root / "att19-cursor-config")
        _write_private(cursor_config / "learner-10-20.json", CURSOR_SENTINEL)
        _write_private(cursor_config / "config.json", json.dumps(LOOKALIKE_CONFIG))
        before = tree_state(cursor_config)
        result = tc.run(_argv(yes=True), extra_env={"LH_CONFIG_DIR": str(cursor_config)})
        _assert_gate_refusal(result, label, json_mode=False)
        if tree_state(cursor_config) != before:
            raise AssertionError(f"{label}: cursor/config directory changed")

    def _native_gate_missing_session() -> bool | None:
        if not tc.is_native:
            return False
        label = "native-gate-missing-session"
        empty_config = _private_dir(tc.root / "att19-missing-session")
        result = tc.run(
            _argv(yes=True, json_output=True),
            extra_env={"LH_CONFIG_DIR": str(empty_config)},
        )
        _assert_gate_refusal(result, label, json_mode=True)
        _assert_empty_dir_unchanged(empty_config, label)

    def _native_gate_env_config_lookalikes() -> bool | None:
        if not tc.is_native:
            return False
        label = "native-gate-env-config-lookalikes"
        lookalike = _private_dir(tc.root / "att19-lookalikes")
        (lookalike / tc.cookie_file_name).write_bytes(tc.cookie_file.read_bytes())
        (lookalike / tc.cookie_file_name).chmod(0o600)
        _write_private(lookalike / "learner-10-20.json", CURSOR_SENTINEL)
        _write_private(lookalike / "config.json", json.dumps(LOOKALIKE_CONFIG))
        _write_private(lookalike / "course-config.json", json.dumps(LOOKALIKE_CONFIG))
        before = tree_state(lookalike)
        extra_env: dict[str, str | None] = dict(LOOKALIKE_ENV)
        extra_env["LH_CONFIG_DIR"] = str(lookalike)
        extra_env["LIGHTHOUSE_CONFIG_DIR"] = str(lookalike)
        result = tc.run(_argv(yes=True, json_output=True), extra_env=extra_env)
        _assert_gate_refusal(result, label, json_mode=True)
        if tree_state(lookalike) != before:
            raise AssertionError(f"{label}: lookalike config/session/cursor changed")
        if (lookalike / "learner-10-20.json").read_text(encoding="utf-8") != CURSOR_SENTINEL:
            raise AssertionError(f"{label}: learner cursor was modified")

    def _malformed_opt_in() -> None:
        label = "malformed-opt-in"
        for token in (
            "--allow-real-graded-attempt=true",
            "--allow-real-graded-attempt=1",
            "--allow-real-graded",
        ):
            tag = f"{label} {token}"
            result = tc.run(_argv(yes=True, json_output=True, extra=(token,)))
            expect_exit(result, 1, tag)
            doc = parse_json_document(result.stdout)
            if tc.is_native:
                expected = {
                    "ok": False,
                    "error": {"code": "usage", "message": USAGE_MESSAGE},
                }
            else:
                expected = {"error": USAGE_MESSAGE}
            if doc != expected:
                raise AssertionError(f"{tag}: usage document mismatch: {doc!r} != {expected!r}")
            if "Usage:" not in result.stderr or USAGE_MESSAGE not in result.stderr:
                raise AssertionError(f"{tag}: missing sanitized usage diagnostics")
            if stderr_error_line(result) != f"Error: {USAGE_MESSAGE}":
                raise AssertionError(f"{tag}: stderr error line mismatch: {result.stderr!r}")
            if token in result.stdout or token in result.stderr:
                raise AssertionError(f"{tag}: rejected token was echoed")
            _assert_clean(result, tag)
            _assert_config_unchanged(tag)

    _check("dry-run-offline-no-optin", lambda: _dry_run("dry-run-offline", allow_real=False))
    if tc.is_native:
        _check(
            "dry-run-offline-with-optin",
            lambda: _dry_run("dry-run-optin", allow_real=True),
        )
    _check("dry-run-tty-no-prompt", lambda: _dry_run("dry-run-tty", allow_real=False, tty=True))
    _check("help-graded-labels", _help)
    _check("opt-in-requires-yes-json", lambda: _non_tty_confirmation(json_mode=True))
    _check("opt-in-requires-yes-human", lambda: _non_tty_confirmation(json_mode=False))
    _check("reference-tty-decline", _reference_tty_decline)
    _check("reference-tty-confirm-preflight", _reference_tty_confirm_preflight)
    _check("native-tty-missing-opt-in", _native_tty_missing_opt_in)
    _check("native-opt-in-yes-preflight", _native_opt_in_preflight_refusal)
    _check("native-gate-human-cursor", _native_gate_human_cursor)
    _check("native-gate-missing-session", _native_gate_missing_session)
    _check("native-gate-env-config-lookalikes", _native_gate_env_config_lookalikes)
    _check("malformed-opt-in", _malformed_opt_in)

    if _state_without_locks(tc.config) != config_before_no_locks:
        failures.append("final: config tree changed")
    assert_no_secrets_in_config(tc, secrets)
    if failures:
        raise AssertionError("ATT-19 start guard failed: " + " | ".join(failures))
    return {
        "checks": len(checks),
        "verified": checks,
        "safe_refusal": REFUSE_START_ROLE,
    }


@case(
    "ATT-19-attempt-start-tty-confirmation",
    "graded start TTY confirmation: explicit opt-in without --yes declines/EOFs without requests or cursor, exact stderr warning/prompt and clean JSON, interactive acceptance reaches the safe refusal",
    "ATT-19",
)
def att_19_attempt_start_tty_confirmation(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    install_routes(tc, _refusal_routes())
    config_before_no_locks = _state_without_locks(tc.config)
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

    def _argv() -> list[str]:
        argv = ["student", "attempt", "start", str(COURSE_ID), str(QUIZ_ID)]
        if tc.is_native:
            argv.append("--allow-real-graded-attempt")
        argv.append("--json")
        return argv

    def _assert_json_clean(result: Any, label: str) -> Any:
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
        if any(
            marker in result.stdout
            for marker in (START_WARNING, PROMPT_START, "[y/N]")
        ):
            raise AssertionError(
                f"{label}: confirmation prompt leaked into stdout: {result.stdout[:300]!r}"
            )
        return parse_json_document(result.stdout)

    def _assert_config_unchanged(label: str) -> None:
        if _state_without_locks(tc.config) != config_before_no_locks:
            raise AssertionError(f"{label}: config tree changed")
        if (tc.config / "learner-10-20.json").exists():
            raise AssertionError(f"{label}: interaction wrote a learner cursor")

    def _assert_no_requests(result: Any, label: str) -> None:
        if result.requests:
            raise AssertionError(
                f"{label}: interaction made fixture requests: {len(result.requests)}"
            )
        assert_no_secrets_in_result(result, secrets, label)

    def _run_pty(label: str, payload: str | bytes) -> Any:
        return run_scripted_tty(
            tc,
            _argv(),
            actions=[TtyAction(PROMPT_START, payload, stream="stderr")],
            timeout=20.0,
        )

    def _decline(payload: str, tag: str) -> None:
        label = f"tty-decline-{tag}"
        result = _run_pty(label, payload)
        expect_exit(result, 1, label)
        doc = _assert_json_clean(result, label)
        if tc.is_native:
            expected = {
                "ok": False,
                "error": {"code": "cancelled", "message": NEEDS_YES},
                "details": {"cancelled": True},
            }
            expected_stderr = f"{START_PROMPT} {NEEDS_YES}\n"
        else:
            expected = {"cancelled": True}
            expected_stderr = f"{START_PROMPT}{NEEDS_YES}\n"
        if doc != expected:
            raise AssertionError(f"{label}: cancel document mismatch: {doc!r} != {expected!r}")
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: interactive stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        _assert_no_requests(result, label)
        _assert_config_unchanged(label)

    def _eof() -> None:
        label = "tty-eof"
        result = _run_pty(label, b"\x04")
        expect_exit(result, 1, label)
        doc = _assert_json_clean(result, label)
        if tc.is_native:
            expected = {
                "ok": False,
                "error": {"code": "cancelled", "message": NEEDS_YES},
                "details": {"cancelled": True},
            }
            expected_stderr = f"{START_PROMPT} {NEEDS_YES}\n"
        else:
            expected = {
                "mode": "learner",
                "course_id": COURSE_ID,
                "quiz_id": QUIZ_ID,
                "error": REFERENCE_EOF_MESSAGE,
            }
            expected_stderr = f"{START_PROMPT}{REFERENCE_EOF_MESSAGE}\n"
        if doc != expected:
            raise AssertionError(f"{label}: EOF document mismatch: {doc!r} != {expected!r}")
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: interactive stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        _assert_no_requests(result, label)
        _assert_config_unchanged(label)

    def _accept() -> None:
        label = "tty-accept-preflight-refusal"
        result = _run_pty(label, "y\n")
        expect_exit(result, 1, label)
        doc = _assert_json_clean(result, label)
        if tc.is_native:
            expected = {
                "ok": False,
                "error": {"code": "refused", "message": REFUSE_START_ROLE},
            }
            expected_stderr = f"{START_PROMPT} {REFUSE_START_ROLE}\n"
        else:
            expected = {
                "mode": "learner",
                "course_id": COURSE_ID,
                "quiz_id": QUIZ_ID,
                "error": REFUSE_START_ROLE,
            }
            expected_stderr = f"{START_PROMPT}{REFUSE_START_ROLE}\n"
        if doc != expected:
            raise AssertionError(f"{label}: refusal document mismatch: {doc!r} != {expected!r}")
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: interactive stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", QUIZ_DETAIL_PATH),
                ("GET", SUMMARY_PATH),
            ],
            label,
            cookies=cookies,
        )
        assert_no_secrets_in_result(result, secrets, label)
        _assert_config_unchanged(label)

    _check("tty-decline-empty-default", lambda: _decline("\n", "empty-default"))
    _check("tty-decline-n", lambda: _decline("n\n", "n"))
    _check("tty-eof", _eof)
    _check("tty-accept-preflight", _accept)

    if _state_without_locks(tc.config) != config_before_no_locks:
        failures.append("final: config tree changed")
    assert_no_secrets_in_config(tc, secrets)
    if failures:
        raise AssertionError("ATT-19 TTY start confirmation failed: " + " | ".join(failures))
    return {
        "checks": len(checks),
        "verified": checks,
        "graded_warning": START_WARNING,
    }
