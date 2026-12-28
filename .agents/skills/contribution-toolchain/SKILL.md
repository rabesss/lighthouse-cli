---
name: contribution-toolchain
description: >-
  Build lh and run every check before opening a PR (unit tests, comparison
  with the Python CLI, lint, secret scans). Use when a change is ready to
  validate or CI is red.
---

# Contribution toolchain

The commands are in [CONTRIBUTING.md](../../../CONTRIBUTING.md#build-and-test).
Run them in this order:

1. `scripts/build.sh TOOLCHAIN fixture`, then the unit tests.
2. `tests/run_all.py --filter` with the cases for your change.
3. `ruff check .`, `python scripts/check_secrets.py`,
   `python tests/check_coverage.py`, `pytest -q`.
4. Push. CI runs all comparison cases in about six minutes.

If a check fails, see `docs/runbooks/ci-red-triage.md`.

## Common failures

- **`private hosts mapping did not resolve to loopback`:** this machine looks
  names up through `systemd-resolved` before `/etc/hosts`. Put `files` first on
  the `hosts:` line of `/etc/nsswitch.conf`, or run the suites on Ubuntu 24.04.
- **Python-side failures in help or prompt cases:** the packages in
  `/tmp/lh-ref-deps` are not the pinned ones. Run `scripts/setup-reference.sh`
  again.
- **The secret check fails:** see the Secrets part of the runbook. Never
  regenerate the baseline just to pass.
