# Runbook: red CI on lighthouse-cli

Audience: maintainers and agents reacting to a failed check on a PR or `main`.

## 1. Identify the failing job

CI (`ci.yml`) has a `checks` job and six `build and compare` jobs, which
`comparison` sums up.

| Step | Local command |
| --- | --- |
| `checks`: secret scans | `python scripts/check_secrets.py` (working tree) and `gitleaks git .` (history, uses `.gitleaks.toml`) |
| `checks`: the rest | `ruff check . && python tests/check_coverage.py && pytest -q` |
| `build and compare` | the commands in [CONTRIBUTING.md](../../CONTRIBUTING.md#build-and-test); add `--filter CASE` for the case named in the `failed:` lines of the log |

CI skips draft PRs; it runs once the PR is marked ready.

## 2. Fix by category

- **Lint** — run `ruff check . --fix`, review the result, commit. The code is
  not auto-formatted; keep edits in the style of the surrounding code.
- **Comparison:** `ref=fail` means the Python side broke: check Python 3.12 and
  the pinned packages. `native=fail` means `lh` changed. Fix `lh`; change the
  case only for a deliberate difference that is in `docs/decisions.md`.
- **Secrets** — treat every finding as real until proven otherwise.
  - *Real leak:* revoke and rotate the credential first; then remove it from
    the file, and from history if it was pushed. Never "baseline" a real
    secret.
  - *False positive (working tree):* prefer an inline
    `# pragma: allowlist secret` on that one line. If a baseline entry is
    unavoidable, refresh deliberately with
    `detect-secrets scan --baseline .secrets.baseline`, then review each new or
    changed entry with `detect-secrets audit .secrets.baseline` and explain in
    the PR why each is benign. Never regenerate or blanket-approve the baseline
    to turn CI green.
  - *Stale baseline* (gate reports "stale"): tracked lines moved. Refresh as
    above and confirm the diff only moves line numbers of audited entries.
  - *False positive (gitleaks history):* add the exact fingerprint to
    `.gitleaksignore`; never disable a rule or exclude whole paths. The
    fingerprints name commits, so merge PRs that add some with a merge commit.
- **Policies:** a repository rule was broken (an unpinned package or action, a
  missing file). Fix that rather than the test.

## 3. Escalation

If `main` is red: fix forward on a branch and request review; do not force-push
or disable gates.
