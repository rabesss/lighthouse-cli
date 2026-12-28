"""Run every comparison case of every suite, several at a time.

Each case runs in its own process, so a stuck or crashed case cannot affect
another. ``--shard 2/6`` runs one sixth of the cases, for CI.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TESTS = Path(__file__).resolve().parent
REPO = TESTS.parent
SUITES = (
    "auth_parity/run_differential.py",
    "read_parity/run_differential.py",
    "read_parity/run_role_differential.py",
    "download_parity/run_download_differential.py",
    "shared_parity/run_shared_differential.py",
    "shared_extra/run_extra_differential.py",
    "shared_limits/run_limits_differential.py",
    "cli_parity/run_cli_differential.py",
    "write_parity/run_write_differential.py",
)


# The harness itself uses the reference packages, for example to open sealed files.
os.environ["PYTHONPATH"] = os.pathsep.join(
    [*filter(None, [os.environ.get("PYTHONPATH")]), "/tmp/lh-ref-deps", "/tmp/lh-ref-ws-deps", str(REPO)]
)


def list_cases(suite: str) -> list[str]:
    done = subprocess.run(
        [sys.executable, str(TESTS / suite), "--list"],
        cwd=REPO, capture_output=True, text=True, check=True,
    )
    return [line.split("\t")[0] for line in done.stdout.splitlines() if "\t" in line]


def run_case(suite: str, case: str, native_bin: str, timeout: float) -> tuple[bool, float, str]:
    started = time.monotonic()
    try:
        done = subprocess.run(
            [sys.executable, str(TESTS / suite), "--native-bin", native_bin, "--filter", case],
            cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
            timeout=timeout,
        )
        ok, output = done.returncode == 0, done.stdout
    except subprocess.TimeoutExpired:
        ok, output = False, f"timed out after {timeout:.0f}s"
    return ok, time.monotonic() - started, output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", default=os.environ.get("LH_FIXTURE_BIN", ""), required=False)
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--shard", default="1/1", help="INDEX/COUNT, counted from 1.")
    parser.add_argument("--filter", default="", help="Only cases whose suite or id contains this text.")
    parser.add_argument("--timeout", type=float, default=600.0, help="Seconds allowed for one case.")
    args = parser.parse_args()
    if not args.native_bin or not os.access(args.native_bin, os.X_OK):
        print("error: pass --native-bin or set LH_FIXTURE_BIN", file=sys.stderr)
        return 2
    native_bin = str(Path(args.native_bin).resolve())
    index, count = (int(part) for part in args.shard.split("/"))
    if not 1 <= index <= count:
        parser.error("--shard must be INDEX/COUNT with INDEX from 1 to COUNT")

    with ThreadPoolExecutor(args.jobs) as pool:
        listed = list(pool.map(list_cases, SUITES))
    cases = [(suite, case) for suite, ids in zip(SUITES, listed, strict=True) for case in ids if args.filter in f"{suite} {case}"]
    chosen = cases[index - 1 :: count]
    if not chosen:
        print("error: no case matches the selection", file=sys.stderr)
        return 2

    failed: list[str] = []

    def one(item: tuple[str, str]) -> None:
        suite, case = item
        ok, seconds, output = run_case(suite, case, native_bin, args.timeout)
        print(f"{'PASS' if ok else 'FAIL'} {suite.split('/')[0]} {case} {seconds:.1f}s", flush=True)
        if not ok:
            failed.append(f"{suite} {case}")
            print("\n".join(f"    {line}" for line in output.splitlines()[-30:]), flush=True)

    with ThreadPoolExecutor(args.jobs) as pool:
        list(pool.map(one, chosen))
    print(f"summary: {len(chosen) - len(failed)} passed, {len(failed)} failed, shard {args.shard} of {len(cases)} cases")
    for name in sorted(failed):
        print(f"failed: {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
