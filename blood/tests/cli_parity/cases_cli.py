"""CLI-01..CLI-07 and CLI-09 representative contract cases."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .support import (
    API_LE,
    CATALOG,
    ENROLLMENTS_PATH,
    HELP_CORE_LEAVES,
    HELP_ROLE_LEAVES,
    ORIGIN,
    REQUIRED_ARG_LEAVES,
    SEMESTERS_PATH,
    USAGE_MESSAGE,
    WHOAMI_PATH,
    Leaf,
    Reply,
    Result,
    TargetCase,
    TtyAction,
    assert_config_saved,
    assert_error_line,
    assert_error_stdout_empty,
    assert_failure_payload,
    assert_human_canonical_contains,
    assert_human_contains,
    assert_human_omits,
    assert_json_doc_equals,
    assert_leaf_help,
    assert_modes,
    assert_no_path_temps,
    assert_no_secrets_in_result,
    assert_no_tmp_files,
    assert_one_strict_json,
    assert_private_config,
    assert_requests,
    assert_requests_unordered,
    assert_strict_json_text,
    assert_usage_human,
    assert_usage_json,
    canonical_help,
    canonical_message,
    case_registry,
    config_file_at,
    config_path,
    default_config_dir,
    default_download_dir,
    enrollment,
    enrollment_page,
    expect_exit,
    expect_no_stderr,
    expect_stdout_empty,
    install_routes,
    json_reply,
    leaf_from_key,
    list_tree,
    manifest_filename,
    objects_page,
    parse_failure,
    parse_json_document,
    parse_success,
    parse_usage_failure,
    read_course_config,
    request_targets,
    run_announcement_list,
    run_assignment_list,
    run_calendar_list,
    run_config,
    run_content,
    run_course_list,
    run_grade_list,
    run_leaf,
    run_quiz_list,
    run_quiz_show,
    run_raw,
    run_process_pair,
    run_scripted_tty,
    run_semester_list,
    run_with_umask,
    seed_config_dir,
    seed_cookies,
    stderr_error_line,
    text_reply,
    write_course_config,
    write_private,
    write_raw_config,
)

CASES, case = case_registry()


def _api_path(course_id: int | str, suffix: str) -> str:
    return f"/d2l/api/le/1.93/{course_id}/{suffix.lstrip('/')}"


def _reference_import_hook(tc: TargetCase, args: list[str]) -> tuple[int, str, str, set[str]]:
    """Run reference CLI in a subprocess recording imported module names."""
    log_path = tc.tmp / f"imports-{abs(hash(tuple(args)))}.json"
    code = r"""
import importlib.abc, json, sys
log_path = sys.argv[1]
loaded = set()
class Recorder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        loaded.add(fullname)
        return None
sys.meta_path.insert(0, Recorder())
from lighthouse_cli.cli import cli
code = 0
try:
    cli(sys.argv[2:])
except SystemExit as exc:
    code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
finally:
    for name in list(sys.modules):
        loaded.add(name)
    with open(log_path, "w", encoding="utf-8") as handle:
        json.dump(sorted(loaded), handle)
raise SystemExit(code)
"""
    env = tc.build_env()
    completed = subprocess.run(
        [sys.executable, "-c", code, str(log_path), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        cwd=str(tc.cwd),
        env=env,
        timeout=30,
    )
    modules = set(json.loads(log_path.read_text(encoding="utf-8"))) if log_path.exists() else set()
    return (
        completed.returncode,
        completed.stdout.decode("utf-8", errors="replace"),
        completed.stderr.decode("utf-8", errors="replace"),
        modules,
    )


def _banned_imports(modules: set[str]) -> set[str]:
    banned_prefixes = (
        "requests",
        "lighthouse_cli.api",
        "lighthouse_cli.ms_auth",
        "lighthouse_cli.assessment_api",
        "lighthouse_cli.auth",
        "lighthouse_cli.commands",
        "lighthouse_cli.submit",
        "lighthouse_cli.credential_store",
        "lighthouse_cli.course_config",
        "lighthouse_cli.show",
        "playwright",
        "websockets",
    )
    return {
        module
        for module in modules
        if any(module == prefix or module.startswith(prefix + ".") for prefix in banned_prefixes)
    }


def _canonical_version(text: str) -> str:
    return text.replace("lighthouse-cli, version", "lh, version")


def _raise_collected(prefix: str, failures: list[str]) -> None:
    if not failures:
        return
    shown = "; ".join(failures[:5])
    more = f" (+{len(failures) - 5} more)" if len(failures) > 5 else ""
    raise AssertionError(f"{prefix}: {shown}{more}")


# ---------------------------------------------------------------------------
# CLI-01 — help, version, lazy imports, native runtime independence
# ---------------------------------------------------------------------------

@case(
    "CLI-01-root-version-dispatch",
    "root help/version, documented help content, and listed commands dispatch",
    "CLI-01",
)
def cli_01_root_version_dispatch(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []

    version = tc.run(["--version"])
    if version.exit_code != 0 or version.stderr != "" or _canonical_version(version.stdout) != "lh, version 0.1.0\n":
        failures.append(
            f"--version exit={version.exit_code} stdout={version.stdout!r} stderr={version.stderr!r}"
        )

    root_help: Result | None = None
    for label, args in (("empty argv", []), ("--help", ["--help"])):
        result = tc.run(args)
        if result.exit_code != 0:
            failures.append(f"{label} exit={result.exit_code} stderr={result.stderr[:200]!r}")
            continue
        if result.stderr.strip():
            failures.append(f"{label} wrote stderr={result.stderr[:200]!r}")
        text = canonical_help(result.stdout)
        if "Usage:" not in text or "--help" not in text or "--version" not in text:
            failures.append(f"{label} missing root help structure")
        if "Command not available in this build yet" in text:
            failures.append(f"{label} reports unavailable commands")
        if not result.stdout.strip():
            failures.append(f"{label} printed empty help")
        if label == "--help":
            root_help = result

    if root_help is not None:
        lowered = canonical_help(root_help.stdout).lower()
        for needed, description in (
            ("read", "reads explanation"),
            ("write remotely", "remote-write explanation"),
            ("write local files", "local-write explanation"),
            ("--json", "JSON control explanation"),
            ("instructor", "instructor role boundary"),
            ("student", "student role boundary"),
            ("auth", "auth boundary"),
        ):
            if needed not in lowered:
                failures.append(f"root help missing {description} ({needed!r})")
        # Commands listed in root help must actually be available: this catches
        # the native root-help/dispatcher mismatch without requiring old names.
        in_commands = False
        listed: list[str] = []
        for line in canonical_help(root_help.stdout).splitlines():
            if line.strip() == "Commands:":
                in_commands = True
                continue
            if in_commands:
                if line and not line.startswith(" "):
                    break
                stripped = line.strip()
                if stripped:
                    listed.append(stripped.split()[0])
        if not listed:
            failures.append("root help did not list any commands")
        for command in listed:
            result = tc.run([command, "--help"])
            if result.exit_code != 0:
                failures.append(
                    f"listed command {command!r} --help exit={result.exit_code} "
                    f"stderr={stderr_error_line(result)!r}"
                )
            elif "Command not available in this build yet" in result.stdout + result.stderr:
                failures.append(f"listed command {command!r} reports unavailable")
            elif result.requests:
                failures.append(f"listed command {command!r} --help contacted fixture")

    # Native CLI must start without Python on PATH; reference help is checked
    # for lazy imports in the next cases.
    if tc.is_native:
        for args in (["--version"], ["--help"], ["auth", "status", "--help"], ["config", "course", "--help"]):
            result = tc.run(args, extra_env={"PATH": "/nonexistent-bin"})
            if result.exit_code != 0:
                failures.append(
                    f"native PATH-less {args} exit={result.exit_code} stderr={result.stderr[:200]!r}"
                )
            if result.requests:
                failures.append(f"native PATH-less {args} contacted fixture")
        # No Python-based sidecar may be required for --version/--help.
        if "--version" in (root_help.stdout if root_help else "") and "Python" in (root_help.stdout if root_help else ""):
            failures.append("native help mentions Python runtime requirement")

    _raise_collected("CLI-01 root/version/dispatch failed", failures)
    return {"listed_commands": len(locals().get("listed", []))}


@case(
    "CLI-01-lazy-help-core",
    "reference help is lazy for root/auth/config/content/download/submit",
    "CLI-01",
)
def cli_01_lazy_help_core(tc: TargetCase) -> dict[str, Any]:
    args_list = [
        ["--help"],
        ["auth", "--help"],
        ["auth", "login", "--help"],
        ["auth", "status", "--help"],
        ["auth", "import-session", "--help"],
        ["config", "--help"],
        ["config", "courses", "--help"],
        ["content", "--help"],
        ["download", "--help"],
        ["submit", "--help"],
    ]
    failures: list[str] = []
    if tc.is_native:
        # Native has no Python dependency; verify its help works bare-PATH.
        for args in args_list:
            mapped = {
                ("config", "courses", "--help"): ["config", "course", "--help"],
            }.get(tuple(args))
            result = tc.run(mapped or args, extra_env={"PATH": "/nonexistent-bin"})
            if result.exit_code != 0:
                failures.append(f"native {mapped or args} exit={result.exit_code}")
            if result.requests:
                failures.append(f"native {mapped or args} contacted fixture")
        _raise_collected("CLI-01 native independence failed", failures)
        return {"lazy_commands": len(args_list)}

    for args in args_list:
        code, stdout, stderr, modules = _reference_import_hook(tc, args)
        if code != 0:
            failures.append(f"reference {args} exit={code} stderr={stderr[:160]!r}")
            continue
        banned = _banned_imports(modules)
        if banned:
            failures.append(f"reference {args} imported HTTP/command modules: {sorted(banned)[:4]}")
        if not stdout.strip():
            failures.append(f"reference {args} printed empty help")
    _raise_collected("CLI-01 lazy help core failed", failures)
    return {"lazy_commands": len(args_list)}


@case(
    "CLI-01-lazy-preview-attempt-gap",
    "reference preview/attempt help must not load HTTP/browser modules",
    "CLI-01",
)
def cli_01_lazy_preview_attempt(tc: TargetCase) -> dict[str, Any]:
    """Coverage CLI-01 requires help not to load HTTP/browser code.

    The recorded reference currently imports requests/CLI HTTP modules for
    these help paths; keeping this case exposes the real reference gap rather
    than weakening the contract.  Native preview/attempt help is unwired too.
    """
    args_list = [
        ["instructor", "preview", "--help"],
        ["instructor", "preview", "start", "--help"],
        ["student", "attempt", "--help"],
        ["student", "attempt", "start", "--help"],
    ]
    failures: list[str] = []
    if tc.is_native:
        for args in args_list:
            result = tc.run(args)
            if result.exit_code != 0:
                failures.append(f"native {args} exit={result.exit_code} stderr={result.stderr[:120]!r}")
            elif "Command not available in this build yet" in result.stdout + result.stderr:
                failures.append(f"native {args} reports unavailable")
        _raise_collected("CLI-01 preview/attempt help failed", failures)
        return {"preview_attempt_help": len(args_list)}

    for args in args_list:
        code, stdout, stderr, modules = _reference_import_hook(tc, args)
        if code != 0:
            failures.append(f"reference {args} exit={code} stderr={stderr[:160]!r}")
            continue
        banned = _banned_imports(modules)
        if banned:
            failures.append(f"reference {args} loaded HTTP/browser modules: {sorted(banned)[:5]}")
    _raise_collected("CLI-01 reference preview/attempt help lazy-import gap", failures)
    return {"preview_attempt_help": len(args_list)}


def _help_sweep(tc: TargetCase, leaves: tuple[Leaf, ...], label: str) -> dict[str, Any]:
    failures: list[str] = []
    for leaf in leaves:
        old_argv = [*(leaf.old_help_argv or leaf.old_argv), "--help"]
        new_argv = [*leaf.new_argv, "--help"]
        argv = new_argv if tc.is_native else old_argv
        result = tc.run(argv)
        try:
            assert_leaf_help(tc, result, f"{label} {leaf.key}", leaf)
        except AssertionError as exc:
            failures.append(str(exc))
        if result.requests:
            failures.append(f"{label} {leaf.key}: help contacted fixture")
    _raise_collected(f"CLI-01 leaf help sweep failed ({label})", failures)
    return {"leaves": len(leaves)}


@case(
    "CLI-01-leaf-help-core",
    "catalog leaf help for core/auth/config/read/write leaves",
    "CLI-01",
)
def cli_01_leaf_help_core(tc: TargetCase) -> dict[str, Any]:
    return _help_sweep(tc, HELP_CORE_LEAVES, "core")


@case(
    "CLI-01-leaf-help-role",
    "catalog leaf help for shared role reads, role-only leaves, preview and attempt",
    "CLI-01",
)
def cli_01_leaf_help_role(tc: TargetCase) -> dict[str, Any]:
    return _help_sweep(tc, HELP_ROLE_LEAVES, "role")


# ---------------------------------------------------------------------------
# CLI-04 — usage errors: generic, exit codes, no echoed rejected values
# ---------------------------------------------------------------------------

@case(
    "CLI-04-usage-json-unknown-option-catalog",
    "every catalog leaf rejects an unknown option with generic JSON usage",
    "CLI-04",
)
def cli_04_usage_json_unknown_option(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    canary = "--not-a-real-option-SECRETCANARY"
    for leaf in CATALOG:
        if leaf.key.startswith("config.courses.") and not tc.is_native:
            # Old config is a single hybrid leaf: the variant flag options take
            # values, so an option-shaped canary would be consumed as --add /
            # --remove's value.  Probe the leaf itself, offline parse error.
            base = list(leaf.old_help_argv or ["config", "courses"])
            result = tc.run([*base, canary, "--json"])
        else:
            result = run_leaf(tc, leaf, [canary], json_output=True)
        label = f"leaf {leaf.key}"
        try:
            assert_usage_json(tc, result, label, rejected=(canary, "SECRETCANARY"))
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")
        if result.requests:
            failures.append(f"{label}: usage error contacted fixture")
    _raise_collected("CLI-04 JSON unknown-option catalog failed", failures)
    return {"leaves": len(CATALOG)}


@case(
    "CLI-04-usage-json-missing-args-catalog",
    "catalog leaves with required arguments emit generic JSON usage when missing",
    "CLI-04",
)
def cli_04_usage_json_missing_args(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    missing_token = "MISSINGARG"
    for leaf in REQUIRED_ARG_LEAVES:
        if tc.is_native:
            result = run_leaf(tc, leaf, json_output=True)
            try:
                assert_usage_json(tc, result, f"leaf {leaf.key}", rejected=(missing_token,))
            except AssertionError as exc:
                failures.append(str(exc))
            if result.requests:
                failures.append(f"leaf {leaf.key}: missing-arg usage contacted fixture")
        else:
            if leaf.old_missing_argv is None:
                continue
            result = tc.run([*leaf.old_missing_argv, "--json"])
            try:
                assert_usage_json(tc, result, f"leaf {leaf.key}", rejected=(missing_token,))
            except AssertionError as exc:
                failures.append(str(exc))
            if result.requests:
                failures.append(f"leaf {leaf.key}: missing-arg usage contacted fixture")
    _raise_collected("CLI-04 JSON missing-argument catalog failed", failures)
    return {"leaves": len(REQUIRED_ARG_LEAVES)}


@case(
    "CLI-04-usage-human-and-echo",
    "human usage exit 2 stderr-only, rejected values never echoed, --json after -- is positional",
    "CLI-04",
)
def cli_04_usage_human_and_echo(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    canary = "SECRETCANARY-42"

    # Representative human missing-argument invocations across command groups.
    human_cases = [
        ("content", ["content", "show"] if tc.is_native else ["content"]),
        ("quiz", ["quiz", "1"]),
        ("auth verify", ["auth", "verify"]),
        ("instructor role id", ["instructor", "quiz", "1"]),
        ("preview action id", ["instructor", "preview", "start"]),
        ("config add", ["config", "course", "add"] if tc.is_native else ["config", "courses", "--add"]),
    ]
    for label, argv in human_cases:
        result = tc.run(argv)
        try:
            assert_usage_human(tc, result, f"human usage {label}", rejected=(canary,))
        except AssertionError as exc:
            failures.append(str(exc))
        if result.requests:
            failures.append(f"human usage {label}: contacted fixture")

    # Removed/bad flag values must not be echoed in JSON or human mode.
    bad_flag_cases = [
        ("bad mfa JSON", ["auth", "login", "--mfa-method", canary, "--json"]),
        ("bad flag JSON", ["auth", "login", "--password", canary, "--json"]),
        ("bad flag human", ["auth", "login", "--password", canary]),
    ]
    for label, argv in bad_flag_cases:
        result = tc.run(argv)
        if label.endswith("JSON"):
            try:
                assert_usage_json(tc, result, f"bad option {label}", rejected=(canary,))
            except AssertionError as exc:
                failures.append(str(exc))
        else:
            try:
                assert_usage_human(tc, result, f"bad option {label}", rejected=(canary,))
            except AssertionError as exc:
                failures.append(str(exc))
        if result.requests:
            failures.append(f"bad option {label}: contacted fixture")

    # A --json token after bare -- is positional, never an option switch.
    dashdash = tc.run(["auth", "import-session", "--", "--json"])
    try:
        assert_usage_human(tc, dashdash, "dashdash --json positional")
    except AssertionError as exc:
        failures.append(str(exc))
    if "--json" in dashdash.stdout and dashdash.stdout.strip().startswith("{"):
        failures.append("dashdash --json was treated as a JSON flag")
    if dashdash.requests:
        failures.append("dashdash usage contacted fixture")

    _raise_collected("CLI-04 human/echo usage failed", failures)
    return {"human_cases": len(human_cases) + len(bad_flag_cases) + 1}


# ---------------------------------------------------------------------------
# CLI-02 — JSON success: one strict stdout document, clean stderr
# ---------------------------------------------------------------------------

@case(
    "CLI-02-json-success-representative",
    "representative wired leaves emit one strict JSON document and empty stderr",
    "CLI-02",
)
def cli_02_json_success(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    checks = 0

    def check(
        label: str,
        result: Result,
        expected: Any,
        *,
        cookies: dict[str, str] | None = None,
        requests: list[tuple[str, str]] | None = None,
    ) -> None:
        nonlocal checks
        checks += 1
        try:
            expect_no_stderr(result, label)
            assert_one_strict_json(tc, result, label)
            data = parse_success(tc, result, label)
            if data != expected:
                raise AssertionError(f"{label}: data mismatch: {data!r} != {expected!r}")
            if requests is not None:
                assert_requests(result, requests, label, cookies=cookies)
        except AssertionError as exc:
            failures.append(str(exc))

    # Config list works offline and returns a JSON array/empty envelope.
    check(
        "CLI-02 config list empty",
        run_config(tc, "list", json_output=True),
        [],
        requests=[],
    )

    cookies, _secrets = seed_cookies(tc)

    # Semester list.
    install_routes(
        tc,
        {
            ("GET", SEMESTERS_PATH): json_reply(
                [{"OrgUnitId": 58272, "Name": "Sem IV", "Code": "0902_IV"}]
            )
        },
    )
    check(
        "CLI-02 semesters",
        run_semester_list(tc, json_output=True),
        [{"OrgUnitId": 58272, "Name": "Sem IV", "Code": "0902_IV"}],
        cookies=cookies,
        requests=[("GET", SEMESTERS_PATH)],
    )

    # Course list.
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(8001, "Signals & Systems", "SIG101")])
            )
        },
    )
    check(
        "CLI-02 courses",
        run_course_list(tc, json_output=True),
        [
            {
                "OrgUnitId": 8001,
                "Name": "Signals & Systems",
                "Code": "SIG101",
                "IsActive": True,
                "semester": "",
                "semester_source": "unmapped",
            }
        ],
        cookies=cookies,
        requests=[("GET", ENROLLMENTS_PATH)],
    )

    # Content show with an empty module tree.
    toc = _api_path(8001, "content/toc")
    install_routes(tc, {("GET", toc): json_reply({"CourseId": 8001, "Modules": []})})
    check(
        "CLI-02 content",
        run_content(tc, "8001", json_output=True),
        {"course_id": 8001, "modules": []},
        cookies=cookies,
        requests=[("GET", toc)],
    )

    # Single-course grades with empty gradebook.
    schema = _api_path(8001, "grades/")
    values = _api_path(8001, "grades/values/myGradeValues/")
    install_routes(
        tc,
        {
            ("GET", schema): json_reply([]),
            ("GET", values): json_reply({"Objects": []}),
        },
    )
    check(
        "CLI-02 grades",
        run_grade_list(tc, "8001", json_output=True),
        {"course_id": 8001, "grades": []},
        cookies=cookies,
        requests=[("GET", schema), ("GET", values)],
    )

    _raise_collected("CLI-02 JSON success representative failed", failures)
    return {"checks": checks}


# ---------------------------------------------------------------------------
# CLI-03 — JSON failure: one document, fixed message, no secret/URL echo
# ---------------------------------------------------------------------------

def _check_json_failure(
    tc: TargetCase,
    result: Result,
    label: str,
    *,
    expected_message: str,
    expected_payload: dict[str, Any],
    stderr_line: str | None = None,
    stderr_contains: str | None = None,
    forbidden: tuple[str, ...] = (),
) -> None:
    raw = assert_one_strict_json(tc, result, label)
    _doc, message = parse_failure(tc, result, label)
    if message != expected_message:
        raise AssertionError(f"{label}: message mismatch: {message!r} != {expected_message!r}")
    assert_failure_payload(tc, raw, expected_payload, label)
    if stderr_line is not None:
        assert_error_line(result, stderr_line, label)
    if stderr_contains is not None and stderr_contains not in canonical_message(result.stderr):
        raise AssertionError(
            f"{label}: stderr missing {stderr_contains!r}: {result.stderr[:400]!r}"
        )
    if "Traceback" in result.stderr or "Traceback" in result.stdout:
        raise AssertionError(f"{label}: failure leaked a traceback")
    for token in forbidden:
        if token and (token in result.stdout or token in result.stderr):
            raise AssertionError(f"{label}: failure echoed forbidden token {token!r}")


@case(
    "CLI-03-json-failure-one-document",
    "remote failures keep one JSON document, fixed messages, stderr diagnostics, no secret body",
    "CLI-03",
)
def cli_03_json_failure(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    cookies, secrets = seed_cookies(tc)
    secret_body = "password=FA778SECRET token=FA778TOKEN https://lighthouse.manipal.edu/d2l/home?token=FA778URL"  # pragma: allowlist secret

    # Semester list 503: one JSON failure document with semesters payload.
    install_routes(
        tc,
        {("GET", SEMESTERS_PATH): text_reply(secret_body, status=503)},
    )
    result = run_semester_list(tc, json_output=True)
    try:
        _check_json_failure(
            tc,
            result,
            "CLI-03 semesters 503",
            expected_message="Remote server error (HTTP 503).",
            expected_payload={"semesters": []},
            stderr_line="Error: Remote server error (HTTP 503).",
            forbidden=("FA778SECRET", "FA778TOKEN", "FA778URL", "password=", "?token="),
        )
        assert_requests(result, [("GET", SEMESTERS_PATH)], "CLI-03 semesters 503", cookies=cookies)
        assert_no_secrets_in_result(result, secrets, "CLI-03 semesters 503")
    except AssertionError as exc:
        failures.append(str(exc))

    # Content show 500: one JSON document with the course payload.
    toc = _api_path(8001, "content/toc")
    install_routes(tc, {("GET", toc): text_reply(secret_body, status=500)})
    result = run_content(tc, "8001", json_output=True)
    try:
        _check_json_failure(
            tc,
            result,
            "CLI-03 content 500",
            expected_message="Remote server error (HTTP 500).",
            expected_payload={"course_id": 8001, "modules": []},
            stderr_line="Error: Remote server error (HTTP 500).",
            forbidden=("FA778SECRET", "FA778TOKEN", "FA778URL", "password=", "?token="),
        )
        assert_requests(result, [("GET", toc)], "CLI-03 content 500", cookies=cookies)
    except AssertionError as exc:
        failures.append(str(exc))

    # Announcements failure keeps its course/announcements payload.
    news = _api_path(8201, "news/")
    install_routes(tc, {("GET", news): text_reply(secret_body, status=500)})
    result = run_announcement_list(tc, "8201", json_output=True)
    try:
        _check_json_failure(
            tc,
            result,
            "CLI-03 announcements 500",
            expected_message="Remote server error (HTTP 500).",
            expected_payload={"course_id": 8201, "announcements": []},
            stderr_contains="Remote server error (HTTP 500).",
            forbidden=("FA778SECRET", "FA778TOKEN", "FA778URL", "password=", "?token="),
        )
        assert_requests(result, [("GET", news)], "CLI-03 announcements 500", cookies=cookies)
    except AssertionError as exc:
        failures.append(str(exc))

    _raise_collected("CLI-03 JSON failure failed", failures)
    return {"failures_checked": 3}


# ---------------------------------------------------------------------------
# CLI-05 — sanitization, secret shapes, transport text, strict JSON
# ---------------------------------------------------------------------------

@case(
    "CLI-05-semester-sanitization-and-transport",
    "semester labels reject controls/secrets/objects, preserve prose; transport text is bounded",
    "CLI-05",
)
def cli_05_sanitization(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    cookies, secrets = seed_cookies(tc)
    records = [
        {"OrgUnitId": 58272, "Name": "Signals & Systems", "Code": "Session 1"},
        {"OrgUnitId": 58273, "Name": "Token Ring Networks", "Code": "Password Security"},
        {"OrgUnitId": 58274, "Name": "password=SUPERSECRET\x1b[31m", "Code": "token=CODESECRET\nline"},
        {"OrgUnitId": 58275, "Name": '"password": "hunter2"', "Code": "password hunter2"},  # pragma: allowlist secret
        {"OrgUnitId": 58276, "Name": "Bearer abc123XYZ", "Code": "--password hunter2"},
        {"OrgUnitId": 58277, "Name": '{"nested":"SECRET"}', "Code": "https://x.test/?access_token=SECRET"},
        {"OrgUnitId": 58278, "Name": "A" * 600, "Code": 12345},
        {"OrgUnitId": "bad", "Name": "Skipped", "Code": "X"},
    ]
    expected = [
        {"OrgUnitId": 58272, "Name": "Signals & Systems", "Code": "Session 1"},
        {"OrgUnitId": 58273, "Name": "Token Ring Networks", "Code": "Password Security"},
        {"OrgUnitId": 58274, "Name": "", "Code": ""},
        {"OrgUnitId": 58275, "Name": "", "Code": ""},
        {"OrgUnitId": 58276, "Name": "", "Code": ""},
        {"OrgUnitId": 58277, "Name": "", "Code": ""},
        {"OrgUnitId": 58278, "Name": "", "Code": ""},
    ]
    install_routes(tc, {("GET", SEMESTERS_PATH): json_reply(records)})
    result = run_semester_list(tc, json_output=True)
    try:
        expect_no_stderr(result, "CLI-05 semester json")
        assert_one_strict_json(tc, result, "CLI-05 semester json")
        data = parse_success(tc, result, "CLI-05 semester json")
        if data != expected:
            raise AssertionError(f"CLI-05 semester projection mismatch: {data!r} != {expected!r}")
        assert_requests(result, [("GET", SEMESTERS_PATH)], "CLI-05 semester json", cookies=cookies)
        assert_no_secrets_in_result(result, secrets, "CLI-05 semester json")
        for token in (
            "SUPERSECRET",
            "CODESECRET",
            "hunter2",
            "abc123",
            "nested",
            "access_token",
            "password=",
            "\x1b",
            "\nline",
        ):
            if token in result.stdout:
                raise AssertionError(f"CLI-05 semester JSON leaked forbidden token {token!r}")
        if not all(word in result.stdout for word in ("Signals & Systems", "Session 1", "Token Ring Networks", "Password Security")):
            raise AssertionError("CLI-05 semester JSON dropped ordinary prose labels")
    except AssertionError as exc:
        failures.append(str(exc))

    # Secret-shaped transport text/URLs on a failure must collapse to a fixed
    # message and never reach stdout, stderr, or the JSON document.
    news = _api_path(8301, "news/")
    transport_body = (
        'password=TRANSPORT_SECRET "password":"QUOTEDSECRET" '  # pragma: allowlist secret
        "Authorization: Bearer BEARERTOKEN "
        "https://lighthouse.manipal.edu/d2l/home?token=URLSECRET"
    )
    install_routes(tc, {("GET", news): text_reply(transport_body, status=503)})
    failure = run_announcement_list(tc, "8301", json_output=True)
    try:
        _check_json_failure(
            tc,
            failure,
            "CLI-05 transport failure",
            expected_message="Remote server error (HTTP 503).",
            expected_payload={"course_id": 8301, "announcements": []},
            stderr_contains="Remote server error (HTTP 503).",
            forbidden=(
                "TRANSPORT_SECRET",
                "QUOTEDSECRET",
                "BEARERTOKEN",
                "URLSECRET",
                "password=",
                "Bearer",
                "https://lighthouse.manipal.edu/d2l/home",
            ),
        )
        assert_requests(failure, [("GET", news)], "CLI-05 transport failure", cookies=cookies)
    except AssertionError as exc:
        failures.append(str(exc))

    _raise_collected("CLI-05 sanitization failed", failures)
    return {"semester_records": len(expected)}


# ---------------------------------------------------------------------------
# CLI-06 — plain aligned tables and ordered worker blocks
# ---------------------------------------------------------------------------

_RICH_BOX_CHARS = set("┏┓┗┛┃┡┩│─╭╮╰╯═║╔╗╚╝╇")


def _assert_plain_table(stdout: str, title: str, columns: list[str], label: str) -> list[str]:
    lines = stdout.splitlines()
    try:
        title_index = lines.index(title)
    except ValueError:
        # Title lines are printed after a leading blank line.
        try:
            title_index = next(i for i, line in enumerate(lines) if line.strip() == title)
        except StopIteration:
            raise AssertionError(f"{label}: title {title!r} missing from {stdout[:500]!r}") from None
    if any(char in _RICH_BOX_CHARS for char in stdout):
        raise AssertionError(f"{label}: rich box drawing appears in plain fallback output")
    if "\t" in stdout:
        raise AssertionError(f"{label}: plain table used tabs")
    header_index = title_index + 1
    while header_index < len(lines) and not lines[header_index].strip():
        header_index += 1
    if header_index + 1 >= len(lines):
        raise AssertionError(f"{label}: table has no header/separator lines")
    header = lines[header_index].rstrip()
    separator = lines[header_index + 1].rstrip()
    import re as _re

    header_cells = _re.split(r"\s{2,}", header.strip())
    if header_cells != columns:
        raise AssertionError(f"{label}: header cells {header_cells!r} != {columns!r}")
    sep_cells = _re.split(r"\s{2,}", separator.strip())
    if len(sep_cells) != len(columns) or not all(set(cell) == {"-"} and cell for cell in sep_cells):
        raise AssertionError(f"{label}: separator row is not plain dashed columns: {separator!r}")
    rows: list[str] = []
    for line in lines[header_index + 2 :]:
        if not line.strip():
            continue
        rows.append(line.rstrip())
    return rows


@case(
    "CLI-06-plain-tables-and-worker-blocks",
    "missing rich renders plain aligned tables; all-course worker blocks stay contiguous and sorted JSON",
    "CLI-06",
)
def cli_06_plain_tables_workers(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    cookies, _secrets = seed_cookies(tc)

    semester_records = [
        {"OrgUnitId": 58272, "Name": "Sem IV", "Code": "0902_IV"},
        {"OrgUnitId": 58273, "Name": "Sem V", "Code": "0902_V"},
    ]
    install_routes(tc, {("GET", SEMESTERS_PATH): json_reply(semester_records)})
    human = run_semester_list(tc)
    try:
        expect_exit(human, 0, "CLI-06 semesters human")
        expect_no_stderr(human, "CLI-06 semesters human")
        rows = _assert_plain_table(human.stdout, "Semesters", ["ID", "Name", "Code"], "CLI-06 semesters human")
        if (
            len(rows) != 2
            or not all(token in rows[0] for token in ("58272", "Sem IV", "0902_IV"))
            or not all(token in rows[1] for token in ("58273", "Sem V", "0902_V"))
        ):
            raise AssertionError(f"CLI-06 semester table rows mismatch: {rows!r}")
        if any(char in human.stdout for char in "┏┓┗┛┃┡┩│─╭╮╰╯═║╔╗╚╝╇"):
            raise AssertionError("CLI-06 semesters table rendered rich box characters")
        assert_requests(human, [("GET", SEMESTERS_PATH)], "CLI-06 semesters human", cookies=cookies)
    except AssertionError as exc:
        failures.append(str(exc))

    # JSON is unaffected by the missing rich dependency and stays strict.
    install_routes(tc, {("GET", SEMESTERS_PATH): json_reply(semester_records)})
    sem_json = run_semester_list(tc, json_output=True)
    try:
        expect_no_stderr(sem_json, "CLI-06 semesters json")
        assert_one_strict_json(tc, sem_json, "CLI-06 semesters json")
        if parse_success(tc, sem_json, "CLI-06 semesters json") != semester_records:
            raise AssertionError("CLI-06 semester JSON changed when rich was missing")
    except AssertionError as exc:
        failures.append(str(exc))

    # Course list plain table.
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page(
                    [
                        enrollment(8001, "Signals & Systems", "SIG101"),
                        enrollment(8002, "Algorithms", "ALG202"),
                    ]
                )
            )
        },
    )
    course_human = run_course_list(tc)
    try:
        expect_exit(course_human, 0, "CLI-06 courses human")
        expect_no_stderr(course_human, "CLI-06 courses human")
        rows = _assert_plain_table(
            course_human.stdout,
            "Courses (2)",
            ["ID", "Name", "Semester", "Active"],
            "CLI-06 courses human",
        )
        if len(rows) != 2 or not any("Signals & Systems" in row for row in rows) or not any(
            "Algorithms" in row for row in rows
        ):
            raise AssertionError(f"CLI-06 course table rows mismatch: {rows!r}")
        if any(char in course_human.stdout for char in "┏┓┗┛┃┡┩│─╭╮╰╯═║╔╗╚╝╇"):
            raise AssertionError("CLI-06 courses table rendered rich box characters")
    except AssertionError as exc:
        failures.append(str(exc))

    # All-course workers print whole blocks; empty courses stay quiet; JSON is
    # sorted by course id even when enrollment order differs.
    enrollment_items = [
        enrollment(8102, "Second Course", "S2"),
        enrollment(8103, "Empty Course", "E3"),
        enrollment(8101, "First Course", "F1"),
    ]
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page(enrollment_items)),
        ("GET", _api_path(8101, "news/")): json_reply(
            objects_page(
                [
                    {
                        "Id": 1,
                        "Title": "First notice",
                        "Body": "First body text",
                        "CreatedDate": "2025-01-02T03:04:05Z",
                    }
                ]
            )
        ),
        ("GET", _api_path(8102, "news/")): json_reply(
            objects_page(
                [
                    {
                        "Id": 2,
                        "Title": "Second notice",
                        "Body": "Second body text",
                        "CreatedDate": "2025-01-03T03:04:05Z",
                    }
                ]
            )
        ),
        ("GET", _api_path(8103, "news/")): json_reply(objects_page([])),
    }
    install_routes(tc, routes)
    all_human = run_announcement_list(tc)
    try:
        expect_exit(all_human, 0, "CLI-06 announcements human")
        expect_no_stderr(all_human, "CLI-06 announcements human")
        if "Empty Course" in all_human.stdout or "No announcements found" in all_human.stdout:
            raise AssertionError("CLI-06 empty all-course announcement was not quiet")
        blocks = all_human.stdout.split("\n📢 ")[1:]
        if len(blocks) != 2:
            raise AssertionError(f"CLI-06 expected two announcement blocks, got {len(blocks)}: {all_human.stdout[:400]!r}")
        titles = sorted(block.splitlines()[0] for block in blocks)
        if titles != ["First Course", "Second Course"]:
            raise AssertionError(f"CLI-06 announcement blocks mismatch: {titles!r}")
        for block in blocks:
            first_line = block.splitlines()[0]
            if first_line == "First Course":
                if "First notice" not in block or "First body text" not in block:
                    raise AssertionError("CLI-06 First Course block is incomplete")
                if "Second notice" in block or "Second body text" in block:
                    raise AssertionError("CLI-06 First Course block interleaved with Second Course")
            elif first_line == "Second Course":
                if "Second notice" not in block or "Second body text" not in block:
                    raise AssertionError("CLI-06 Second Course block is incomplete")
                if "First notice" in block or "First body text" in block:
                    raise AssertionError("CLI-06 Second Course block interleaved with First Course")
            else:
                raise AssertionError(f"CLI-06 unexpected block title {first_line!r}")
        assert_requests_unordered(
            all_human,
            [
                ("GET", ENROLLMENTS_PATH),
                ("GET", _api_path(8101, "news/")),
                ("GET", _api_path(8102, "news/")),
                ("GET", _api_path(8103, "news/")),
            ],
            "CLI-06 announcements human",
            cookies=cookies,
        )
    except AssertionError as exc:
        failures.append(str(exc))

    install_routes(tc, routes)
    all_json = run_announcement_list(tc, json_output=True)
    try:
        expect_no_stderr(all_json, "CLI-06 announcements json")
        assert_one_strict_json(tc, all_json, "CLI-06 announcements json")
        expected_json = [
            {
                "course_id": 8101,
                "announcements": [
                    {
                        "Id": 1,
                        "Title": "First notice",
                        "Body": "First body text",
                        "CreatedDate": "2025-01-02T03:04:05Z",
                    }
                ],
            },
            {
                "course_id": 8102,
                "announcements": [
                    {
                        "Id": 2,
                        "Title": "Second notice",
                        "Body": "Second body text",
                        "CreatedDate": "2025-01-03T03:04:05Z",
                    }
                ],
            },
            {"course_id": 8103, "announcements": []},
        ]
        data = parse_success(tc, all_json, "CLI-06 announcements json")
        if data != expected_json:
            raise AssertionError(f"CLI-06 all-course JSON mismatch: {data!r}")
    except AssertionError as exc:
        failures.append(str(exc))

    _raise_collected("CLI-06 plain tables/workers failed", failures)
    return {"tables": 2, "announcement_blocks": 2}


# ---------------------------------------------------------------------------
# CLI-07 — interactive prompts/confirmations and cancellation
# ---------------------------------------------------------------------------

@case(
    "CLI-07-config-mid-semester-eof-partial-save",
    "mid-semester EOF saves partial config instead of cancelling",
    "CLI-07",
)
def cli_07_config_mid_eof(tc: TargetCase) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page(
                    [
                        enrollment(8101, "Signals & Systems", "SIG101"),
                        enrollment(8102, "Algorithms", "ALG202"),
                    ]
                )
            )
        },
    )
    result = run_config(tc, "setup", stdin="8101,8102\nSem IX\n")
    expect_exit(result, 0, "CLI-07 config partial EOF")
    expect_no_stderr(result, "CLI-07 config partial EOF")
    canonical_stdout = canonical_message(result.stdout)
    if "Saving partial changes..." not in canonical_stdout:
        raise AssertionError(
            f"CLI-07 mid-semester EOF did not save partial changes: {result.stdout[:600]!r}"
        )
    if "Updated tracking config: 1 course(s) updated." not in canonical_stdout:
        raise AssertionError(
            f"CLI-07 partial-save count mismatch: {result.stdout[:400]!r}"
        )
    config_file = config_path(tc)
    if not config_file.is_file():
        raise AssertionError("CLI-07 partial EOF did not write course config")
    saved = read_course_config(tc)
    expected = {"tracked_courses": {"8101": {"name": "Signals & Systems", "semester": "Sem IX"}}}
    if saved != expected:
        raise AssertionError(f"CLI-07 partial config mismatch: {saved!r} != {expected!r}")
    assert_modes(tc.config, 0o700)
    assert_modes(config_file, 0o600)
    assert_no_path_temps(tc.config, "CLI-07 config partial EOF")
    assert_requests(result, [("GET", ENROLLMENTS_PATH)], "CLI-07 config partial EOF", cookies=cookies)
    return {"partial_courses": 1}


def _submit_routes() -> dict[tuple[str, str], Any]:
    return {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(8001, "Signals & Systems", "SIG101")])
        ),
        ("GET", _api_path(8001, "dropbox/folders/")): json_reply(
            objects_page([{"Id": 801, "Name": "Assignment 1", "SubmissionType": 0}])
        ),
        ("GET", _api_path(8001, "dropbox/folders/801")): json_reply(
            {"Id": 801, "Name": "Assignment 1", "SubmissionType": 0}
        ),
    }


def _submit_argv(tc: TargetCase, path: Path, *extra: str) -> list[str]:
    if tc.is_native:
        return ["assignment", "submit", "8001", "801", "--file", str(path), *extra]
    return ["submit", "8001", "801", "--file", str(path), *extra]


@case(
    "CLI-07-submit-confirm-json-stderr",
    "JSON submit confirmation prompts on stderr; decline and EOF cancel without reading file or POST",
    "CLI-07",
)
def cli_07_submit_confirm(tc: TargetCase) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    answer = tc.cwd / "answer.txt"
    answer.write_bytes(b"SUBMIT_BODY_SECRET")
    answer.chmod(0o000)
    failures: list[str] = []
    for label, payload in (("decline", "n\n"), ("eof", b"\x04")):
        install_routes(tc, _submit_routes())
        native_opt_in = ["--allow-real-submission"] if tc.is_native else []
        result = run_scripted_tty(
            tc,
            _submit_argv(tc, answer, "--json", *native_opt_in),
            actions=[TtyAction("Confirm [y/N]: ", payload, stream="stderr")],
        )
        try:
            expect_exit(result, 0, f"CLI-07 submit {label}")
            assert_one_strict_json(tc, result, f"CLI-07 submit {label}")
            data = parse_success(tc, result, f"CLI-07 submit {label}")
            if data != {"cancelled": True}:
                raise AssertionError(f"CLI-07 submit {label}: cancelled JSON mismatch: {data!r}")
            if "Confirm [y/N]: " not in result.stderr:
                raise AssertionError(f"CLI-07 submit {label}: prompt missing from stderr: {result.stderr[:300]!r}")
            if "Submit to 'Assignment 1' in 'Signals & Systems'?" not in result.stderr:
                raise AssertionError(f"CLI-07 submit {label}: confirmation banner missing from stderr")
            if "Submission cancelled." not in result.stderr:
                raise AssertionError(f"CLI-07 submit {label}: cancellation notice missing from stderr")
            for prompt_text in ("Confirm [y/N]", "Submit to", "Submission cancelled"):
                if prompt_text in result.stdout:
                    raise AssertionError(f"CLI-07 submit {label}: prompt text leaked to stdout")
            assert_requests(
                result,
                [
                    ("GET", ENROLLMENTS_PATH),
                    ("GET", _api_path(8001, "dropbox/folders/")),
                    ("GET", _api_path(8001, "dropbox/folders/801")),
                ],
                f"CLI-07 submit {label}",
                cookies=cookies,
            )
            if answer.read_bytes() != b"SUBMIT_BODY_SECRET" or (answer.stat().st_mode & 0o777) != 0:
                raise AssertionError(f"CLI-07 submit {label}: local file changed")
        except AssertionError as exc:
            failures.append(str(exc))
    _raise_collected("CLI-07 submit confirmation failed", failures)
    return {"cancellations": 2}


@case(
    "CLI-07-submit-noninteractive-and-dry-run",
    "non-interactive submit without --yes refuses before client; --dry-run needs no --yes and never uploads",
    "CLI-07",
)
def cli_07_submit_guards(tc: TargetCase) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    answer = tc.cwd / "answer.txt"
    body = b"SUBMIT_GUARD_SECRET"
    answer.write_bytes(body)
    answer.chmod(0o600)
    failures: list[str] = []

    # Non-TTY without --yes/--dry-run: fixed refusal before any request.
    install_routes(tc, _submit_routes())
    refused = run_raw(
        tc,
        ["submit", "8001", "801", "--file", str(answer), "--json"],
        ["assignment", "submit", "8001", "801", "--file", str(answer), "--json"],
    )
    try:
        _check_json_failure(
            tc,
            refused,
            "CLI-07 submit non-TTY refusal",
            expected_message=(
                "Refusing to submit without --yes in non-interactive mode. "
                "Use --yes flag to confirm."
            ),
            expected_payload={},
            stderr_line=(
                "Error: Refusing to submit without --yes in non-interactive mode. "
                "Use --yes flag to confirm."
            ),
            forbidden=("SUBMIT_GUARD_SECRET",),
        )
        if refused.requests:
            raise AssertionError("CLI-07 submit non-TTY refusal contacted the fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    # Dry-run works non-interactively, reads only size, and never POSTs.
    install_routes(tc, _submit_routes())
    dry = run_raw(
        tc,
        ["submit", "8001", "801", "--file", str(answer), "--dry-run", "--json"],
        ["assignment", "submit", "8001", "801", "--file", str(answer), "--dry-run", "--json"],
    )
    try:
        expect_no_stderr(dry, "CLI-07 submit dry-run")
        assert_one_strict_json(tc, dry, "CLI-07 submit dry-run")
        data = parse_success(tc, dry, "CLI-07 submit dry-run")
        expected = {
            "dry_run": True,
            "course_id": 8001,
            "course_name": "Signals & Systems",
            "folder_id": 801,
            "folder_name": "Assignment 1",
            "folder_verified": True,
            "file": {"name": "answer.txt", "size_bytes": len(body)},
        }
        if data != expected:
            raise AssertionError(f"CLI-07 submit dry-run mismatch: {data!r} != {expected!r}")
        assert_requests(
            dry,
            [
                ("GET", ENROLLMENTS_PATH),
                ("GET", _api_path(8001, "dropbox/folders/")),
                ("GET", _api_path(8001, "dropbox/folders/801")),
            ],
            "CLI-07 submit dry-run",
            cookies=cookies,
        )
        if any(request.method != "GET" for request in dry.requests):
            raise AssertionError("CLI-07 submit dry-run issued a non-GET request")
        if answer.read_bytes() != body:
            raise AssertionError("CLI-07 submit dry-run modified the local file")
    except AssertionError as exc:
        failures.append(str(exc))

    _raise_collected("CLI-07 submit guards failed", failures)
    return {"scenarios": 2}


@case(
    "CLI-07-role-json-confirm-stderr",
    "role create confirmation prompt stays on stderr in JSON mode and cancellations are one document",
    "CLI-07",
)
def cli_07_role_confirm(tc: TargetCase) -> dict[str, Any]:
    argv = (
        [
            "instructor",
            "quiz",
            "create",
            "8001",
            "--name",
            "Quiz One",
            "--json",
            "--allow-real-assessment-create",
        ]
        if tc.is_native
        else ["instructor", "quiz-create", "8001", "--name", "Quiz One", "--json"]
    )
    result = run_scripted_tty(
        tc,
        argv,
        actions=[TtyAction("Create a hidden quiz in course 8001?", "n\n", stream="stderr")],
    )
    expect_exit(result, 1, "CLI-07 role JSON confirm")
    doc = assert_one_strict_json(tc, result, "CLI-07 role JSON confirm")
    if tc.is_native:
        # D-06 may wrap the cancellation envelope; require a failure envelope
        # that carries no prompt text and indicates cancellation.
        if not isinstance(doc, dict) or doc.get("ok") is not False:
            raise AssertionError(f"CLI-07 role JSON confirm: native shape mismatch: {doc!r}")
        details = doc.get("details")
        error = doc.get("error") if isinstance(doc.get("error"), dict) else {}
        if not (
            (isinstance(details, dict) and details.get("cancelled") is True)
            or "cancelled" in str(error.get("message", "")).lower()
        ):
            raise AssertionError(f"CLI-07 role JSON confirm: cancellation not represented: {doc!r}")
    elif doc != {"cancelled": True}:
        raise AssertionError(f"CLI-07 role JSON confirm: reference cancelled mismatch: {doc!r}")
    if "Create a hidden quiz in course 8001?" not in result.stderr:
        raise AssertionError("CLI-07 role JSON confirm: prompt missing from stderr")
    if "Creation cancelled." not in result.stderr:
        raise AssertionError("CLI-07 role JSON confirm: cancellation message missing from stderr")
    if "Create a hidden quiz" in result.stdout:
        raise AssertionError("CLI-07 role JSON confirm: prompt leaked to stdout")
    if result.requests:
        raise AssertionError("CLI-07 role JSON confirm contacted fixture")
    return {"confirmation": 1}


# ---------------------------------------------------------------------------
# CLI-09 — config/download defaults, env prefix, old-state isolation, opt-ins
# ---------------------------------------------------------------------------

def _tree_state(root: Path) -> dict[str, Any]:
    state: dict[str, Any] = {}
    if not root.exists():
        return state
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            state[rel] = ("link", os.readlink(path))
        elif path.is_dir():
            state[rel] = ("dir", path.stat().st_mode & 0o777)
        elif path.is_file():
            state[rel] = ("file", path.read_bytes(), path.stat().st_mode & 0o777)
    return state


@case(
    "CLI-09-config-env-prefix-and-default-path",
    "target honors its own config env, ignores the foreign prefix, and writes private default config under HOME",
    "CLI-09",
)
def cli_09_config_env_defaults(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    own_key = tc.env_name("CONFIG_DIR")
    foreign_key = "LIGHTHOUSE_CONFIG_DIR" if tc.is_native else "LH_CONFIG_DIR"
    foreign_dir = tc.root / "foreign-env-dir"
    foreign_dir.mkdir(mode=0o700)
    own_default = default_config_dir(tc)
    opposite_default = tc.home / (".config/lighthouse-cli" if tc.is_native else ".config/lh")
    foreign_env = {own_key: None, foreign_key: str(foreign_dir)}

    # Default config write: own env removed, foreign prefix pointed at a
    # different directory. The foreign prefix must be ignored.
    reset = run_config(tc, "reset", json_output=True, extra_env=foreign_env)
    try:
        expect_exit(reset, 0, "CLI-09 default reset")
        expect_no_stderr(reset, "CLI-09 default reset")
        assert_one_strict_json(tc, reset, "CLI-09 default reset")
        if parse_success(tc, reset, "CLI-09 default reset") != []:
            raise AssertionError("CLI-09 default reset JSON payload mismatch")
        config_file = config_file_at(own_default)
        if not config_file.is_file():
            raise AssertionError(f"CLI-09 default config was not written at {own_default}")
        if list(foreign_dir.iterdir()):
            raise AssertionError("CLI-09 foreign env prefix directory was written")
        if opposite_default.exists():
            raise AssertionError(f"CLI-09 opposite default config path was created: {opposite_default}")
        assert_modes(own_default, 0o700)
        assert_modes(config_file, 0o600)
        assert_no_path_temps(own_default, "CLI-09 default reset")
        if json.loads(config_file.read_text(encoding="utf-8")) != {"tracked_courses": {}}:
            raise AssertionError("CLI-09 default config content mismatch")
        if reset.requests:
            raise AssertionError("CLI-09 default reset contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    # Default config read with the same foreign env still reads the default.
    listing = run_config(tc, "list", json_output=True, extra_env=foreign_env)
    try:
        expect_exit(listing, 0, "CLI-09 default list")
        expect_no_stderr(listing, "CLI-09 default list")
        assert_one_strict_json(tc, listing, "CLI-09 default list")
        if parse_success(tc, listing, "CLI-09 default list") != []:
            raise AssertionError("CLI-09 default list did not read the default config")
        if listing.requests:
            raise AssertionError("CLI-09 default list contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    # Own env prefix is honored and reads its seeded course config.
    alt_dir = tc.root / "alt-config"
    seed_config_dir(alt_dir, {"4321": {"name": "Alt Course", "semester": "Sem Z"}})
    alt = run_config(
        tc,
        "list",
        json_output=True,
        extra_env={own_key: str(alt_dir), foreign_key: None},
    )
    try:
        expect_exit(alt, 0, "CLI-09 own env list")
        expect_no_stderr(alt, "CLI-09 own env list")
        assert_one_strict_json(tc, alt, "CLI-09 own env list")
        data = parse_success(tc, alt, "CLI-09 own env list")
        if data != [{"id": "4321", "name": "Alt Course", "semester": "Sem Z"}]:
            raise AssertionError(f"CLI-09 own env list mismatch: {data!r}")
        if alt.requests:
            raise AssertionError("CLI-09 own env list contacted fixture")
        if list(foreign_dir.iterdir()):
            raise AssertionError("CLI-09 foreign env dir changed during own-env check")
    except AssertionError as exc:
        failures.append(str(exc))

    _raise_collected("CLI-09 config env/default failed", failures)
    return {"default_path": str(own_default.relative_to(tc.home))}


@case(
    "CLI-09-old-state-isolation",
    "native default reads only ~/.config/lh and imports no old cookies/config/download manifests",
    "CLI-09",
)
def cli_09_old_state_isolation(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    own_key = tc.env_name("CONFIG_DIR")
    old_config_dir = tc.home / ".config/lighthouse-cli"
    new_config_dir = tc.home / ".config/lh"
    old_download_dir = tc.home / "Downloads/lighthouse"
    new_download_dir = tc.home / "Downloads/lh"

    # Old tree (reference's default layout) with config, cookies and saved
    # previews/attempts. Native must not import any of it.
    seed_config_dir(old_config_dir, {"9101": {"name": "Old Course", "semester": "Old Sem"}})
    write_private(old_config_dir / "cookies.json", '{"stored":"OLD_COOKIE_MARKER"}')
    write_private(old_config_dir / "credentials.json", '{"stored":"OLD_CREDENTIAL_MARKER"}')
    write_private(old_config_dir / "previews" / "state.json", '{"preview":"OLD_PREVIEW_MARKER"}')
    write_private(old_config_dir / "attempts" / "state.json", '{"attempt":"OLD_ATTEMPT_MARKER"}')
    old_course_dir = old_download_dir / "Course-9101"
    old_course_dir.mkdir(parents=True, mode=0o700)
    old_course_dir.chmod(0o700)
    write_private(old_course_dir / ".lighthouse.json", '{"old_manifest":true}')
    write_private(old_course_dir / "old.txt", "OLD_DOWNLOAD_MARKER")

    # New tree (native's default layout). Only a new course config is present;
    # no session file exists so old cookies cannot be silently imported.
    seed_config_dir(new_config_dir, {"9202": {"name": "New Course", "semester": "New Sem"}})
    new_course_dir = new_download_dir / "Course-9202"
    new_course_dir.mkdir(parents=True, mode=0o700)
    new_course_dir.chmod(0o700)
    write_private(new_course_dir / ".lh-manifest.json", '{"new_manifest":true}')

    old_before = _tree_state(old_config_dir)
    new_before = _tree_state(new_config_dir)
    downloads_before = _tree_state(tc.home / "Downloads")

    default_env = {own_key: None}
    listing = run_config(tc, "list", json_output=True, extra_env=default_env)
    try:
        expect_exit(listing, 0, "CLI-09 old-state list")
        expect_no_stderr(listing, "CLI-09 old-state list")
        assert_one_strict_json(tc, listing, "CLI-09 old-state list")
        data = parse_success(tc, listing, "CLI-09 old-state list")
        if tc.is_native:
            expected = [{"id": "9202", "name": "New Course", "semester": "New Sem"}]
            forbidden = ("9101", "Old Course", "Old Sem")
        else:
            expected = [{"id": "9101", "name": "Old Course", "semester": "Old Sem"}]
            forbidden = ("9202", "New Course", "New Sem")
        if data != expected:
            raise AssertionError(f"CLI-09 old-state list mismatch: {data!r} != {expected!r}")
        for token in forbidden:
            if token in listing.stdout:
                raise AssertionError(f"CLI-09 default read imported foreign state token {token!r}")
        if listing.requests:
            raise AssertionError("CLI-09 old-state list contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    # Default auth status: old cookies.json must not be imported by native.
    # Both targets report the same safe no-cookies failure when no target-local
    # session exists; native must not warn about unreadable old cookies.
    status = run_raw(tc, ["auth", "status", "--json"], ["auth", "status", "--json"], extra_env=default_env)
    try:
        _check_json_failure(
            tc,
            status,
            "CLI-09 old-state auth status",
            expected_message="No cookies found. Run: lh auth login",
            expected_payload={"valid": False, "unattended_login": {"configured": False, "blocked": False}},
            stderr_line="Error: No cookies found. Run: lh auth login",
            forbidden=("OLD_COOKIE_MARKER", "OLD_CREDENTIAL_MARKER", "OLD_PREVIEW_MARKER", "OLD_ATTEMPT_MARKER"),
        )
        if "Warning:" in status.stderr or "ignoring unreadable" in status.stderr:
            raise AssertionError(f"CLI-09 auth status read an old/corrupt cookie file: {status.stderr[:300]!r}")
        if status.requests:
            raise AssertionError("CLI-09 old-state auth status contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    old_after = _tree_state(old_config_dir)
    new_after = _tree_state(new_config_dir)
    downloads_after = _tree_state(tc.home / "Downloads")

    def _check_tree(before: dict[str, Any], after: dict[str, Any], root: Path, label: str) -> None:
        for key, value in before.items():
            if after.get(key) != value:
                failures.append(f"{label}: seeded file changed: {key}")
        for key in sorted(set(after) - set(before)):
            failures.append(f"{label}: unexpected new file: {key}")

    if tc.is_native:
        # Native's foreign tree is the old layout; it must stay untouched.
        _check_tree(old_before, old_after, old_config_dir, "CLI-09 old config tree")
    else:
        # Reference's foreign tree is the new layout; it must stay untouched.
        _check_tree(new_before, new_after, new_config_dir, "CLI-09 new config tree")
    if downloads_after != downloads_before:
        failures.append("CLI-09 seeded download trees were modified")
    _raise_collected("CLI-09 old-state isolation failed", failures)
    return {"old_tree_untouched": True, "new_tree_untouched": True}


@case(
    "CLI-09-safety-opt-ins-env-prefix",
    "foreign-prefix credential env vars are ignored and non-TTY login fails closed before network",
    "CLI-09",
)
def cli_09_safety_env_prefix(tc: TargetCase) -> dict[str, Any]:
    if tc.is_native:
        extra = {
            "LH_USERNAME": None,
            "LH_PASSWORD": None,
            "LIGHTHOUSE_USERNAME": "legacy-user@example.test",
            "LIGHTHOUSE_PASSWORD": "LEGACY_SECRET_XYZ",  # pragma: allowlist secret
        }
        expected_payload: dict[str, Any] = {}
    else:
        extra = {
            "LIGHTHOUSE_USERNAME": None,
            "LIGHTHOUSE_PASSWORD": None,
            "LH_USERNAME": "new-user@example.test",
            "LH_PASSWORD": "NEW_SECRET_XYZ",  # pragma: allowlist secret
        }
        expected_payload = {"success": False}
    result = run_raw(tc, ["auth", "login", "--json"], ["auth", "login", "--json"], extra_env=extra)
    raw = assert_one_strict_json(tc, result, "CLI-09 foreign credentials")
    _doc, message = parse_failure(tc, result, "CLI-09 foreign credentials")
    expected_message = (
        "Credentials required. Provide LH_USERNAME/LH_PASSWORD environment variables, "
        "use encrypted saved credentials, or run interactively."
    )
    if message != expected_message:
        raise AssertionError(f"CLI-09 foreign credentials message mismatch: {message!r}")
    assert_failure_payload(tc, raw, expected_payload, "CLI-09 foreign credentials")
    assert_error_line(result, f"Error: {expected_message}", "CLI-09 foreign credentials")
    for token in ("legacy-user@example.test", "LEGACY_SECRET_XYZ", "new-user@example.test", "NEW_SECRET_XYZ"):
        if token in result.stdout or token in result.stderr:
            raise AssertionError(f"CLI-09 foreign credentials leaked {token!r}")
    if result.requests:
        raise AssertionError("CLI-09 foreign credentials contacted fixture")
    if list_tree(tc.config):
        raise AssertionError(f"CLI-09 failed login wrote config state: {list_tree(tc.config)!r}")
    return {"opt_in": "environment credentials not bypassed"}


@case(
    "CLI-09-default-download-root",
    "default download uses ~/Downloads/lh, not the old ~/Downloads/lighthouse path",
    "CLI-09",
)
def cli_09_default_download_root(tc: TargetCase) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    body = b"default root binary"
    course_id = 8001
    course_name = "Signals & Systems"
    toc_path = _api_path(course_id, "content/toc")
    topic_path = _api_path(course_id, "content/topics/11/file")
    toc = {
        "CourseId": course_id,
        "Modules": [
            {
                "ModuleId": 1,
                "Title": "Unit 1",
                "Modules": [],
                "Topics": [
                    {
                        "TopicId": 11,
                        "Title": "Notes",
                        "TypeIdentifier": "File",
                        "Url": "",
                        "LastModifiedDate": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        ],
    }
    install_routes(
        tc,
        {
            ("GET", toc_path): json_reply(toc),
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course_id, course_name, "SIG101")])
            ),
            ("GET", topic_path): Reply(
                status=200,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": 'attachment; filename="notes.pdf"',
                    "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT",
                },
                body=body,
            ),
        },
    )
    result = run_raw(
        tc,
        ["download", str(course_id), "--json"],
        ["content", "download", str(course_id), "--json"],
    )
    expect_exit(result, 0, "CLI-09 default download")
    expect_no_stderr(result, "CLI-09 default download")
    assert_one_strict_json(tc, result, "CLI-09 default download")
    data = parse_success(tc, result, "CLI-09 default download")
    root = default_download_dir(tc)
    opposite = tc.home / ("Downloads/lighthouse" if tc.is_native else "Downloads/lh")
    course_dir = root / f"{course_name}-{course_id}"
    if not isinstance(data, dict):
        raise AssertionError(f"CLI-09 default download JSON is not an object: {data!r}")
    if data.get("course_id") != course_id or data.get("folder") != str(course_dir):
        raise AssertionError(f"CLI-09 default download payload mismatch: {data!r}")
    downloaded = data.get("downloaded")
    if not isinstance(downloaded, list) or not downloaded or downloaded[0].get("filename") != "notes.pdf":
        raise AssertionError(f"CLI-09 default download downloaded list mismatch: {downloaded!r}")
    written = course_dir / "Unit 1" / "notes.pdf"
    if not written.is_file() or written.read_bytes() != body:
        raise AssertionError(f"CLI-09 default download did not write {written}")
    if not (course_dir / manifest_filename(tc)).is_file():
        raise AssertionError("CLI-09 default download manifest missing")
    if opposite.exists():
        raise AssertionError(f"CLI-09 download wrote the opposite default root {opposite}")
    assert_requests(
        result,
        [
            ("GET", toc_path),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_path),
        ],
        "CLI-09 default download",
        cookies=cookies,
    )
    return {"default_root": str(root.relative_to(tc.home))}
