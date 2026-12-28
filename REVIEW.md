# Code Review Charter — lighthouse-cli

This is the **single source of truth** for what AI and human reviewers should
check on every pull request. The committed bot configs derive their rules from
it:

| Reviewer | How it reads these rules |
|----------|--------------------------|
| OpenAI Codex (`chatgpt-codex-connector`) | [`AGENTS.md`](AGENTS.md) → `## Review guidelines` |
| Google Jules (`google-labs-jules`) | [`AGENTS.md`](AGENTS.md) (conventions) |
| Devin (`devin-ai-integration`) | [`AGENTS.md`](AGENTS.md) + Devin dashboard/Wiki |
| CodeRabbit | [`.coderabbit.yaml`](.coderabbit.yaml) (also ingests this file + `AGENTS.md`) |
| Qodo Merge | [`.pr_agent.toml`](.pr_agent.toml) + [`best_practices.md`](best_practices.md) |
| Greptile | [`greptile.json`](greptile.json) (loads this file via `customContext`) |
| Kilo Code (`kilo-code-bot`) | **this file** — read from the PR base branch; enable "Use REVIEW.md" in the Kilo dashboard |
| Socket Security | [`socket.yml`](socket.yml) (supply-chain only) |
| Pullfrog | [`AGENTS.md`](AGENTS.md) + Pullfrog dashboard |

> Kilo reads this `REVIEW.md` from the PR **base** branch (so an unreviewed PR
> can't rewrite the policy that judges it) — changes take effect after they
> merge to `main`. Pullfrog and Devin honor `AGENTS.md` and are otherwise
> steered from their dashboards.

Severity: **P0 / Critical** = block merge; **P1 / High** = must address;
**P2 / Medium** = should address.

## P0 — Secrets & credentials

- Never log, print or include in an error a **password, session cookie**
  (`d2lSecureSessionVal`, `d2lSessionVal`, `d2lSameSiteCanaryA`,
  `d2lSameSiteCanaryB`), **TOTP/OTP code**, or **SAML token / `SAMLResponse`**.
- Secrets reach disk only through `lh/store.blood` (AES-256-GCM, key from
  `LH_SECRETS_PASSPHRASE` or the OS keyring), never in plain text.
- No credential files (`.env*`, `credentials*.env`) may be committed.

## P0 — `--json` stdout contract

- With `--json`, **stdout is exactly one JSON document**. Prompts, banners,
  progress, logs and errors go to stderr.
- Commands exit `0` on success and `1` on failure.

## P0 — Remote writes

- A write is sent once and never repeated automatically.
- A write that was sent and got no clear answer is `unknown_outcome`, not a
  plain failure.
- Real submissions, assessment creation and graded quiz changes need their
  `--allow-real-...` option.

## P1 — MFA correctness

- SMS/WhatsApp codes are **server-sent on `BeginAuth`**; a literal `--totp`
  cannot match. Flag code that pre-supplies an SMS code instead of using the
  two-step `auth login` → `auth verify` flow.
- Offline Authenticator TOTP (`PhoneAppOTP`) is device-generated; a pre-provided
  `--totp` **is** valid for `--mfa-method app`. Do not flag that as wrong.
- Resume a pending MFA session only when its saved `mfa_method` matches the
  requested method (an explicit `--mfa-method app` must not hijack a stale SMS
  pending session).

## P1 — C layer

- `lh/native.c` only binds libraries. Check every length and pointer it gets,
  and free everything on each error path.
- No application decisions in C.

## P2 — Dependencies / supply-chain

- Pin versions, and check the SHA-256 of anything downloaded. Flag unfamiliar
  package names.

## What NOT to flag (avoid false positives)

- Passing `--totp` for `--mfa-method app` (offline TOTP) is correct.
- `lighthouse_cli` and `lighthouse` in `tests/`: they are the last Python CLI,
  unpacked by `scripts/setup-reference.sh` for the comparison.
- Passwords, tokens and names in `tests/`: they are made up.

## Agent-Maintained Review Memory
Agents that open or update PRs in this repository must keep this section current when review history shows a repeated pattern. Add dated bullets only for durable repo-specific lessons, not one-off PR commentary.

- 2026-08-14: Pullfrog uses the organization-level Custom OAI connection with
  `glm-5.3`. Keep its endpoint and credentials in the Pullfrog console; do
  not add a Pullfrog OpenCode config or a repo-root `opencode.json`.
