"""Remaining NET-05/NET-06 gap cases not covered elsewhere."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from auth_parity.harness import Reply

from .support import (
    ORIGIN,
    Result,
    TargetCase,
    assert_error_line,
    assert_failure_payload,
    assert_json_doc_equals,
    assert_modes,
    assert_no_path_temps,
    assert_no_tmp_files,
    assert_one_strict_json,
    assert_requests,
    case_registry,
    config_argv,
    config_file_at,
    expect_no_stderr,
    install_routes,
    json_reply,
    objects_page,
    parse_failure,
    parse_success,
    read_course_config,
    run_config,
    run_process_pair,
    run_raw,
    run_with_umask,
    seed_cookies,
    write_raw_config,
)

CASES, case = case_registry()


def _json_failure(
    tc: TargetCase,
    result: Any,
    label: str,
    *,
    expected_message: str,
    expected_payload: dict[str, Any],
    stderr_line: str,
) -> None:
    raw = assert_one_strict_json(tc, result, label)
    _doc, message = parse_failure(tc, result, label)
    if message != expected_message:
        raise AssertionError(f"{label}: message mismatch: {message!r} != {expected_message!r}")
    assert_failure_payload(tc, raw, expected_payload, label)
    assert_error_line(result, stderr_line, label)


def _raise_collected(prefix: str, failures: list[str]) -> None:
    if failures:
        shown = "; ".join(failures[:4])
        more = f" (+{len(failures) - 4} more)" if len(failures) > 4 else ""
        raise AssertionError(f"{prefix}: {shown}{more}")


def _own_reset_args(tc: TargetCase) -> list[str]:
    ref, native = config_argv(tc, "reset", json_output=True)
    return native if tc.is_native else ref


@case(
    "NET-05-config-atomic-umask",
    "config reset applies 0600 at creation under hostile umask, creates missing parent privately, no temp",
    "NET-05",
)
def net_05_config_atomic_umask(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    own_key = tc.env_name("CONFIG_DIR")

    # Hostile umask 0200: the secret/config file must be 0400 (0600 & ~umask),
    # proving the mode is applied at open/creation rather than chmod after a
    # default-mode write.
    config_file = config_file_at(tc.config)
    reset = run_with_umask(tc, _own_reset_args(tc), 0o200)
    try:
        if reset.exit_code != 0:
            raise AssertionError(
                f"NET-05 umask reset exit={reset.exit_code} stdout={reset.stdout[:200]!r} "
                f"stderr={reset.stderr[:200]!r}"
            )
        if reset.stderr.strip():
            raise AssertionError(f"NET-05 umask reset wrote stderr: {reset.stderr[:200]!r}")
        assert_one_strict_json(tc, reset, "NET-05 umask reset")
        if parse_success(tc, reset, "NET-05 umask reset") != []:
            raise AssertionError("NET-05 umask reset JSON payload mismatch")
        if not config_file.is_file():
            raise AssertionError("NET-05 umask reset did not write course-config.json")
        assert_modes(tc.config, 0o700)
        assert_modes(config_file, 0o600 & ~0o200)
        assert_no_path_temps(tc.config, "NET-05 umask reset")
        if read_course_config(tc) != {"tracked_courses": {}}:
            raise AssertionError("NET-05 umask reset config content mismatch")
        if reset.requests:
            raise AssertionError("NET-05 umask reset contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    # Missing nested config parent is created privately, not a traceback.
    nested = tc.root / "nested" / "deep" / "config"
    nested_result = run_config(
        tc,
        "reset",
        json_output=True,
        extra_env={own_key: str(nested)},
    )
    try:
        if nested_result.exit_code != 0 or nested_result.stderr.strip():
            raise AssertionError(
                f"NET-05 nested parent reset failed: exit={nested_result.exit_code} "
                f"stderr={nested_result.stderr[:200]!r}"
            )
        assert_one_strict_json(tc, nested_result, "NET-05 nested parent reset")
        if parse_success(tc, nested_result, "NET-05 nested parent reset") != []:
            raise AssertionError("NET-05 nested parent reset JSON payload mismatch")
        nested_file = config_file_at(nested)
        if not nested_file.is_file():
            raise AssertionError("NET-05 nested parent config file missing")
        assert_modes(nested, 0o700)
        assert_modes(nested_file, 0o600)
        assert_no_path_temps(nested, "NET-05 nested parent reset")
        if json.loads(nested_file.read_text(encoding="utf-8")) != {"tracked_courses": {}}:
            raise AssertionError("NET-05 nested parent config content mismatch")
        if nested_result.requests:
            raise AssertionError("NET-05 nested parent reset contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    _raise_collected("NET-05 config umask/missing-parent failed", failures)
    return {"umask_mode": oct(0o600 & ~0o200)}


@case(
    "NET-05-config-concurrent-and-failure",
    "concurrent config resets stay valid; failed reset leaves target and no temp",
    "NET-05",
)
def net_05_config_concurrent_failure(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    args = _own_reset_args(tc)
    results = run_process_pair(tc, [(args, None), (args, None)])
    try:
        for index, result in enumerate(results):
            label = f"NET-05 concurrent reset {index}"
            if result.exit_code != 0:
                raise AssertionError(
                    f"{label}: exit={result.exit_code} stdout={result.stdout[:200]!r} "
                    f"stderr={result.stderr[:200]!r}"
                )
            if result.stderr.strip():
                raise AssertionError(f"{label}: stderr={result.stderr[:200]!r}")
            assert_one_strict_json(tc, result, label)
            if parse_success(tc, result, label) != []:
                raise AssertionError(f"{label}: payload mismatch")
        config_file = config_file_at(tc.config)
        if not config_file.is_file() or json.loads(config_file.read_text(encoding="utf-8")) != {
            "tracked_courses": {}
        }:
            raise AssertionError("NET-05 concurrent reset left invalid config")
        assert_modes(tc.config, 0o700)
        assert_modes(config_file, 0o600)
        assert_no_tmp_files(tc.config)
    except AssertionError as exc:
        failures.append(str(exc))

    # A directory in place of the config target is a clean failure; target
    # contents stay intact and no temporary file is left behind.
    tc.config.mkdir(parents=True, exist_ok=True, mode=0o700)
    tc.config.chmod(0o700)
    target_dir = config_file_at(tc.config)
    if target_dir.exists() or target_dir.is_symlink():
        target_dir.unlink()
    target_dir.mkdir(mode=0o700)
    keep = target_dir / "keep.txt"
    keep.write_text("KEEP_TARGET_MARKER", encoding="utf-8")
    failed = run_config(tc, "reset", json_output=True)
    try:
        _json_failure(
            tc,
            failed,
            "NET-05 reset target dir",
            expected_message="Command failed.",
            expected_payload={"courses": []},
            stderr_line="Error: Command failed.",
        )
        if not target_dir.is_dir() or keep.read_text(encoding="utf-8") != "KEEP_TARGET_MARKER":
            raise AssertionError("NET-05 failed reset modified the target directory")
        if "KEEP_TARGET_MARKER" in failed.stdout or "KEEP_TARGET_MARKER" in failed.stderr:
            raise AssertionError("NET-05 failed reset echoed target contents")
        assert_no_path_temps(tc.config, "NET-05 reset target dir")
        if failed.requests:
            raise AssertionError("NET-05 failed reset contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    # A regular file as the config parent is a clean fixed failure too.
    blocker = tc.root / "blocker"
    blocker.write_text("BLOCKER_MARKER", encoding="utf-8")
    blocker.chmod(0o600)
    parent_failed = run_config(
        tc,
        "reset",
        json_output=True,
        extra_env={tc.env_name("CONFIG_DIR"): str(blocker / "config")},
    )
    try:
        _json_failure(
            tc,
            parent_failed,
            "NET-05 reset parent file",
            expected_message="Command failed.",
            expected_payload={"courses": []},
            stderr_line="Error: Command failed.",
        )
        if blocker.read_text(encoding="utf-8") != "BLOCKER_MARKER":
            raise AssertionError("NET-05 parent-file failure modified blocker")
        if "blocker" in parent_failed.stdout or "blocker" in parent_failed.stderr:
            raise AssertionError("NET-05 parent-file failure echoed filesystem detail")
        assert_no_tmp_files(tc.root)
        if parent_failed.requests:
            raise AssertionError("NET-05 parent-file failure contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    _raise_collected("NET-05 config concurrency/failure failed", failures)
    return {"concurrent_writers": 2, "failures": 2}


_RACE_NATIVE_PAIRS = 600
_RACE_REFERENCE_PAIRS = 40


def _race_reset_env(tc: TargetCase, home: os.PathLike[str], cfg: os.PathLike[str]) -> dict[str, str]:
    env = tc.build_env()
    env["HOME"] = str(home)
    env["LH_CONFIG_DIR"] = str(cfg)
    env["LIGHTHOUSE_CONFIG_DIR"] = str(cfg)
    return env


def _assert_race_result(tc: TargetCase, result: Result, label: str) -> None:
    if result.exit_code != 0:
        raise AssertionError(
            f"{label}: exit={result.exit_code} stdout={result.stdout[:200]!r} "
            f"stderr={result.stderr[:200]!r}"
        )
    if result.stderr.strip():
        raise AssertionError(f"{label}: stderr={result.stderr[:200]!r}")
    assert_one_strict_json(tc, result, label)
    if parse_success(tc, result, label) != []:
        raise AssertionError(f"{label}: payload mismatch")
    if result.requests:
        raise AssertionError(f"{label}: contacted fixture")


def _assert_fresh_config(cfg: os.PathLike[str], label: str) -> None:
    root = Path(cfg)
    if not root.is_dir() or root.is_symlink():
        raise AssertionError(f"{label}: config dir missing or not a real directory")
    assert_modes(root, 0o700)
    config_file = root / "course-config.json"
    if not config_file.is_file() or config_file.is_symlink():
        raise AssertionError(f"{label}: course-config.json missing or not a regular file")
    assert_modes(config_file, 0o600)
    if json.loads(config_file.read_text(encoding="utf-8")) != {"tracked_courses": {}}:
        raise AssertionError(f"{label}: course-config.json content mismatch")
    assert_no_tmp_files(root)


def _race_concurrent_pairs(
    tc: TargetCase,
    *,
    missing_pairs: int,
    existing_pairs: int,
) -> dict[str, int]:
    args = _own_reset_args(tc)
    argv = tc.command(args)
    failures: list[str] = []
    base_env = tc.build_env()
    for preexisting, count in ((False, missing_pairs), (True, existing_pairs)):
        mode = "existing" if preexisting else "missing"
        for index in range(count):
            label = f"NET-05 race {mode} {index}"
            home = tempfile.mkdtemp(prefix="lh-net05-race-", dir=str(tc.root))
            try:
                os.chmod(home, 0o700)
                cfg = os.path.join(home, "cfg")
                if preexisting:
                    os.mkdir(cfg, 0o700)
                env = dict(base_env)
                env["HOME"] = home
                env["LH_CONFIG_DIR"] = cfg
                env["LIGHTHOUSE_CONFIG_DIR"] = cfg
                mark = tc.fixture.state.snapshot()
                procs = [
                    subprocess.Popen(
                        argv,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        cwd=home,
                        env=env,
                    )
                    for _ in range(2)
                ]
                try:
                    outputs = [proc.communicate(timeout=30) for proc in procs]
                finally:
                    for proc in procs:
                        if proc.poll() is None:
                            proc.kill()
                            proc.wait()
                requests = tc.fixture.state.since(mark)
                results = [
                    Result(
                        target=tc.kind,
                        exit_code=proc.returncode,
                        stdout=stdout.decode("utf-8", errors="replace"),
                        stderr=stderr.decode("utf-8", errors="replace"),
                        duration=0.0,
                        requests=requests if proc_index == 0 else [],
                        argv=args,
                    )
                    for proc_index, (proc, (stdout, stderr)) in enumerate(
                        zip(procs, outputs, strict=True)
                    )
                ]
                for proc_index, result in enumerate(results):
                    _assert_race_result(tc, result, f"{label} process {proc_index}")
                if os.path.islink(cfg) or not os.path.isdir(cfg):
                    raise AssertionError(f"{label}: config dir is not a real directory")
                _assert_fresh_config(cfg, label)
            except AssertionError as exc:
                failures.append(str(exc))
            finally:
                shutil.rmtree(home, ignore_errors=True)
    _raise_collected("NET-05 fresh-home concurrent reset failed", failures)
    return {"missing_pairs": missing_pairs, "existing_pairs": existing_pairs}


@case(
    "NET-05-config-concurrent-fresh-homes",
    "repeated concurrent config resets in fresh homes never fail mkdir races; symlink/file/mode controls hold",
    "NET-05",
)
def net_05_config_concurrent_fresh_homes(tc: TargetCase) -> dict[str, Any]:
    pairs = _RACE_NATIVE_PAIRS if tc.is_native else _RACE_REFERENCE_PAIRS
    observations = _race_concurrent_pairs(
        tc,
        missing_pairs=pairs,
        existing_pairs=pairs,
    )

    # Symlinked config directory is rejected without touching the outside target.
    home = tempfile.mkdtemp(prefix="lh-net05-control-", dir=str(tc.root))
    try:
        os.chmod(home, 0o700)
        outside = os.path.join(home, "outside")
        os.mkdir(outside, 0o700)
        marker = os.path.join(outside, "marker.txt")
        with open(marker, "w", encoding="utf-8") as handle:
            handle.write("OUTSIDE_MARKER")
        os.chmod(marker, 0o600)
        link = os.path.join(home, "cfg-link")
        os.symlink(outside, link)
        _run_fresh_reset_failure(tc, home, link, "NET-05 symlink dir")
        if not os.path.islink(link) or os.readlink(link) != outside:
            raise AssertionError("NET-05 symlink dir: symlink changed")
        if Path(marker).read_text(encoding="utf-8") != "OUTSIDE_MARKER":
            raise AssertionError("NET-05 symlink dir: outside marker changed")
        if os.path.exists(os.path.join(outside, "course-config.json")):
            raise AssertionError("NET-05 symlink dir: wrote through symlink")

        file_dir = os.path.join(home, "file-cfg")
        blocker = os.path.join(home, "blocker")
        with open(blocker, "w", encoding="utf-8") as handle:
            handle.write("BLOCKER_MARKER")
        os.chmod(blocker, 0o600)
        _run_fresh_reset_failure(tc, home, os.path.join(blocker, "cfg"), "NET-05 file parent")
        if Path(blocker).read_text(encoding="utf-8") != "BLOCKER_MARKER":
            raise AssertionError("NET-05 file parent: blocker changed")

        os.mkdir(file_dir, 0o700)
        outside_file = os.path.join(home, "outside-config.json")
        with open(outside_file, "w", encoding="utf-8") as handle:
            handle.write("OUTSIDE_CONFIG_MARKER")
        file_link = os.path.join(file_dir, "course-config.json")
        os.symlink(outside_file, file_link)
        _run_fresh_reset_failure(tc, home, file_dir, "NET-05 symlink config file")
        if not os.path.islink(file_link) or os.readlink(file_link) != outside_file:
            raise AssertionError("NET-05 symlink config file: symlink changed")
        if Path(outside_file).read_text(encoding="utf-8") != "OUTSIDE_CONFIG_MARKER":
            raise AssertionError("NET-05 symlink config file: outside file changed")

        umask_home = os.path.join(home, "umask")
        os.mkdir(umask_home, 0o700)
        umask_cfg = os.path.join(umask_home, "cfg")
        umask_result = run_with_umask(
            tc,
            _own_reset_args(tc),
            0o200,
            extra_env={
                "HOME": umask_home,
                "LH_CONFIG_DIR": umask_cfg,
                "LIGHTHOUSE_CONFIG_DIR": umask_cfg,
            },
        )
        _assert_race_result(tc, umask_result, "NET-05 fresh umask")
        if not os.path.isdir(umask_cfg) or os.path.islink(umask_cfg):
            raise AssertionError("NET-05 fresh umask: config dir missing")
        assert_modes(Path(umask_cfg), 0o700)
        umask_file = Path(umask_cfg) / "course-config.json"
        assert_modes(umask_file, 0o600 & ~0o200)
        assert_no_tmp_files(Path(umask_cfg))
    finally:
        shutil.rmtree(home, ignore_errors=True)
    observations["controls"] = 4
    return observations


def _run_fresh_reset_failure(
    tc: TargetCase,
    home: os.PathLike[str],
    cfg: os.PathLike[str],
    label: str,
) -> Result:
    args = _own_reset_args(tc)
    argv = tc.command(args)
    env = _race_reset_env(tc, home, cfg)
    mark = tc.fixture.state.snapshot()
    started = time.monotonic()
    completed = subprocess.run(
        argv,
        input=b"",
        capture_output=True,
        cwd=str(home),
        env=env,
        timeout=30.0,
    )
    result = Result(
        target=tc.kind,
        exit_code=completed.returncode,
        stdout=completed.stdout.decode("utf-8", errors="replace"),
        stderr=completed.stderr.decode("utf-8", errors="replace"),
        duration=time.monotonic() - started,
        requests=tc.fixture.state.since(mark),
        argv=args,
    )
    _json_failure(
        tc,
        result,
        label,
        expected_message="Command failed.",
        expected_payload={"courses": []},
        stderr_line="Error: Command failed.",
    )
    return result


@case(
    "NET-05-nonfinite-config-projection",
    "non-finite course-config semester blanks only the bad field and keeps valid siblings",
    "NET-05",
)
def net_05_nonfinite_config(tc: TargetCase) -> dict[str, Any]:
    raw_text = (
        '{"tracked_courses":{"9301":{"name":"Valid","semester":"Sem I"},'
        '"9302":{"name":"Bad","semester":NaN}}}'
    )
    path = write_raw_config(tc, raw_text)
    before = path.read_bytes()
    result = run_config(tc, "list", json_output=True)
    if result.stderr.strip():
        raise AssertionError(f"NET-05 nonfinite list stderr: {result.stderr[:200]!r}")
    assert_one_strict_json(tc, result, "NET-05 nonfinite list")
    data = parse_success(tc, result, "NET-05 nonfinite list")
    expected = [
        {"id": "9301", "name": "Valid", "semester": "Sem I"},
        {"id": "9302", "name": "Bad", "semester": ""},
    ]
    if data != expected:
        raise AssertionError(f"NET-05 nonfinite projection mismatch: {data!r} != {expected!r}")
    if path.read_bytes() != before:
        raise AssertionError("NET-05 nonfinite list rewrote config")
    if result.requests:
        raise AssertionError("NET-05 nonfinite list contacted fixture")
    return {"rows": 2}


@case(
    "NET-06-config-local-errors-safe-template",
    "config dir-as-file and secret-bearing parent path yield one JSON document, fixed safe template",
    "NET-06",
)
def net_06_config_errors(tc: TargetCase) -> dict[str, Any]:
    failures: list[str] = []
    # Config dir is a regular file: list is empty success, reset is one clean
    # JSON failure with the fixed template and no path/marker disclosure.
    if tc.config.exists() and tc.config.is_dir():
        # Fresh isolated case normally has no config dir; remove if harness
        # created an empty one.
        tc.config.rmdir()
    tc.config.write_text("CONFIGDIR_FILE_MARKER", encoding="utf-8")
    tc.config.chmod(0o600)
    listing = run_config(tc, "list", json_output=True)
    try:
        if listing.exit_code != 0 or listing.stderr.strip():
            raise AssertionError(
                f"NET-06 config-dir-file list failed: exit={listing.exit_code} "
                f"stderr={listing.stderr[:200]!r}"
            )
        assert_one_strict_json(tc, listing, "NET-06 config-dir-file list")
        if parse_success(tc, listing, "NET-06 config-dir-file list") != []:
            raise AssertionError("NET-06 config-dir-file list payload mismatch")
        if "CONFIGDIR_FILE_MARKER" in listing.stdout or "CONFIGDIR_FILE_MARKER" in listing.stderr:
            raise AssertionError("NET-06 config-dir-file list echoed file contents")
        if listing.requests:
            raise AssertionError("NET-06 config-dir-file list contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    reset = run_config(tc, "reset", json_output=True)
    try:
        _json_failure(
            tc,
            reset,
            "NET-06 config-dir-file reset",
            expected_message="Command failed.",
            expected_payload={"courses": []},
            stderr_line="Error: Command failed.",
        )
        if tc.config.read_text(encoding="utf-8") != "CONFIGDIR_FILE_MARKER":
            raise AssertionError("NET-06 config-dir-file reset modified the file")
        if str(tc.config) in reset.stdout or str(tc.config) in reset.stderr:
            raise AssertionError("NET-06 config-dir-file reset echoed the filesystem path")
        assert_no_tmp_files(tc.root)
        if reset.requests:
            raise AssertionError("NET-06 config-dir-file reset contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    # Secret-shaped parent path must not appear in the sanitized failure.
    secret_parent = tc.root / "password=PARENT_SECRET_MARKER"
    secret_parent.write_text("SECRET_PARENT_FILE", encoding="utf-8")
    secret_parent.chmod(0o600)
    secret_failed = run_config(
        tc,
        "reset",
        json_output=True,
        extra_env={tc.env_name("CONFIG_DIR"): str(secret_parent / "config")},
    )
    try:
        _json_failure(
            tc,
            secret_failed,
            "NET-06 secret parent reset",
            expected_message="Command failed.",
            expected_payload={"courses": []},
            stderr_line="Error: Command failed.",
        )
        for token in ("PARENT_SECRET_MARKER", "password=", str(secret_parent)):
            if token in secret_failed.stdout or token in secret_failed.stderr:
                raise AssertionError(f"NET-06 secret parent reset echoed {token!r}")
        if secret_parent.read_text(encoding="utf-8") != "SECRET_PARENT_FILE":
            raise AssertionError("NET-06 secret parent reset modified the parent file")
        assert_no_tmp_files(tc.root)
        if secret_failed.requests:
            raise AssertionError("NET-06 secret parent reset contacted fixture")
    except AssertionError as exc:
        failures.append(str(exc))

    _raise_collected("NET-06 config local errors failed", failures)
    return {"scenarios": 3}


@case(
    "NET-06-auth-symlink-session-runtime",
    "symlinked cookie/session store fails with Command failed. (not raw symlink/read warning)",
    "NET-06",
)
def net_06_auth_symlink(tc: TargetCase) -> dict[str, Any]:
    tc.config.mkdir(parents=True, exist_ok=True, mode=0o700)
    tc.config.chmod(0o700)
    outside = tc.root / "outside-cookie-target.json"
    outside.write_text("OUTSIDE_COOKIE_MARKER", encoding="utf-8")
    outside.chmod(0o600)
    cookie_name = "session.json" if tc.is_native else "cookies.json"
    link = tc.config / cookie_name
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to(outside)
    result = run_raw(
        tc,
        ["auth", "status", "--json"],
        ["auth", "status", "--json"],
    )
    raw = assert_one_strict_json(tc, result, "NET-06 symlink cookie status")
    _doc, message = parse_failure(tc, result, "NET-06 symlink cookie status")
    expected = "Command failed."
    if message != expected:
        raise AssertionError(
            f"NET-06 symlink cookie status message mismatch: {message!r} != {expected!r}; "
            f"stderr={result.stderr[:300]!r}"
        )
    assert_failure_payload(
        tc,
        raw,
        {"valid": False, "unattended_login": {"configured": False, "blocked": False}},
        "NET-06 symlink cookie status",
    )
    assert_error_line(result, "Error: Command failed.", "NET-06 symlink cookie status")
    for token in ("OUTSIDE_COOKIE_MARKER", "symbolic", "symlink", str(outside), "ignoring unreadable"):
        if token in result.stdout or token in result.stderr:
            raise AssertionError(f"NET-06 symlink cookie status leaked {token!r}")
    if "Warning:" in result.stderr:
        raise AssertionError(f"NET-06 symlink cookie status emitted warning: {result.stderr[:300]!r}")
    if outside.read_text(encoding="utf-8") != "OUTSIDE_COOKIE_MARKER":
        raise AssertionError("NET-06 symlink cookie status modified the outside target")
    if not link.is_symlink() or os.readlink(link) != str(outside):
        raise AssertionError("NET-06 symlink cookie status replaced the symlink")
    if result.requests:
        raise AssertionError("NET-06 symlink cookie status contacted fixture")
    return {"cookie_file": cookie_name}


@case(
    "NET01-responses-closed-low-fd",
    "pagination and 429 retry responses stay closed under a low fd limit",
    "NET-01",
    "NET-02",
)
def net_01_responses_closed_low_fd(tc: TargetCase) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    course = 2191
    values_path = f"/d2l/api/le/1.93/{course}/grades/values/myGradeValues/"
    schema_path = f"/d2l/api/le/1.93/{course}/grades/"
    total_pages = 30
    attempts: dict[int, int] = {}

    def values_route(request: Any) -> Reply:
        page = 1
        for part in request.query.split("&") if request.query else []:
            if part.startswith("page="):
                page = int(part.split("=", 1)[1])
        attempts[page] = attempts.get(page, 0) + 1
        if attempts[page] <= 3:
            return Reply(
                status=429,
                headers={
                    "Retry-After": "0",
                    "Content-Type": "application/json; charset=utf-8",
                },
                body=b"{}",
            )
        if page < total_pages:
            next_url = f"{ORIGIN}{values_path}?page={page + 1}"
            return json_reply(objects_page([], next_url=next_url))
        return json_reply(objects_page([]))

    install_routes(
        tc,
        {
            ("GET", schema_path): json_reply([]),
            ("GET", values_path): values_route,
        },
    )
    argv = (
        ["grade", "list", str(course), "--json"]
        if tc.is_native
        else ["grades", str(course), "--json"]
    )
    env = tc.build_env()
    mark = tc.fixture.state.snapshot()
    started = time.monotonic()
    raw_argv = tc.command(argv)
    completed = subprocess.run(
        ["/bin/sh", "-c", 'ulimit -n 64; exec "$@"', "sh", *raw_argv],
        input=b"",
        capture_output=True,
        cwd=str(tc.cwd),
        env=env,
        timeout=60.0,
    )
    result = Result(
        target=tc.kind,
        exit_code=completed.returncode,
        stdout=completed.stdout.decode("utf-8", errors="replace"),
        stderr=completed.stderr.decode("utf-8", errors="replace"),
        duration=time.monotonic() - started,
        requests=tc.fixture.state.since(mark),
        argv=argv,
    )
    label = "NET-01 closed responses under low fd limit"
    expect_no_stderr(result, label)
    assert_json_doc_equals(tc, result, {"course_id": course, "grades": []}, label)
    expected = [("GET", schema_path)]
    for page in range(1, total_pages + 1):
        target = values_path if page == 1 else f"{values_path}?page={page}"
        expected.extend([("GET", target)] * 4)
    assert_requests(result, expected, label, cookies=cookies)
    if any(attempts.get(page) != 4 for page in range(1, total_pages + 1)):
        raise AssertionError(f"{label}: unexpected request attempts: {attempts!r}")
    return {"requests": len(result.requests), "fd_limit": 64, "pages": total_pages}
