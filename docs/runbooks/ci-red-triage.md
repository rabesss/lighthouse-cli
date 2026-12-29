# Runbook: red CI

| Check | Local command |
| --- | --- |
| `secrets` | `gitleaks git .` |
| `tests` | the commands in [CONTRIBUTING.md](../../CONTRIBUTING.md#build-and-test) |

- **Check:** `check` inspects definitions even when the binary and tests never
  call them. Fix the reported source in `lh/` or `tests/`, not the staged copy.
- **Tests:** use `test -k 'part of the name'` with the build wrapper to isolate
  a failure. Change a test only when the behavior was meant to change.
- **Diagnostics:** lint counts are advisory. If reporting fails, reproduce
  with `lint --dead` and check the compiler error or missing JSON fields.
- **Secrets:** treat every finding as real until proven otherwise. For a real
  leak, revoke the credential first, then remove it. For a false positive, add
  its exact fingerprint to `.gitleaksignore`; never disable a rule. The
  fingerprints name commits, so merge that PR with a merge commit.

If `main` is red, fix forward on a branch. Do not force-push or disable checks.
