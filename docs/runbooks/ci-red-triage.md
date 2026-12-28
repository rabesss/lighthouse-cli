# Runbook: red CI

| Check | Local command |
| --- | --- |
| `secrets` | `gitleaks git .` |
| `tests` | the commands in [CONTRIBUTING.md](../../CONTRIBUTING.md#build-and-test) |

- **Tests:** fix `lh`. Change a test only when the behavior was meant to change.
- **Secrets:** treat every finding as real until proven otherwise. For a real
  leak, revoke the credential first, then remove it. For a false positive, add
  its exact fingerprint to `.gitleaksignore`; never disable a rule. The
  fingerprints name commits, so merge that PR with a merge commit.

If `main` is red, fix forward on a branch. Do not force-push or disable checks.
