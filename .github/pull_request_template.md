## Summary

What this PR changes and why. Reference the issue ("Closes #N") when applicable.

## Changes

-

## Reviewer checklist

- [ ] The comparison cases for this change pass (`tests/run_all.py`).
- [ ] `ruff check .`, `python scripts/check_secrets.py` and `pytest -q` pass.
- [ ] With `--json`, stdout is one JSON document; everything else is on stderr.
- [ ] No real credentials, cookies, TOTP codes or SAML tokens in code, output or
      tests (made-up ones in tests are fine).
- [ ] Remote writes are still sent once, behind their opt-in.
- [ ] A deliberate difference from the Python CLI is in `docs/decisions.md`.
