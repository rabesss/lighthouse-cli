## Summary

What this PR changes and why. Reference the issue ("Closes #N") when applicable.

## Changes

-

## Reviewer checklist

- [ ] The tests pass and cover this change.
- [ ] With `--json`, stdout is one JSON document; everything else is on stderr.
- [ ] No real credentials, cookies, TOTP codes or SAML tokens in code, output or
      tests (made-up ones in tests are fine).
- [ ] Remote writes are still sent once, behind their opt-in.
