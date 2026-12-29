# Runbook: recovering from expired D2L sessions

Audience: users and agents when commands fail with auth errors after previously working.

## Symptoms

- Any command exits 1 with a session/auth error.
- A read that used to work fails with "Permission denied (HTTP 403)". D2L
  answers some reads of an expired session with 403. Reads on the built-in
  connection check `whoami` and report an expired session instead. With
  automatic sign-in set up, commands that change something check it before
  their first request. Otherwise they can still show the 403, so confirm
  with `lh auth status --json`.
- `lh auth status --json` reports missing or stale cookies
  (`d2lSecureSessionVal` and friends).

## Recovery steps

```sh
lh auth status --json     # confirm state (never prints cookie values)
lh auth login --json      # fresh Microsoft SSO flow
```

- With a stored authenticator (`"unattended_login": {"configured": true}`),
  commands sign in again by themselves and `auth login` needs no prompt. If they
  fail with "automatic sign-in failed (<category>)", fix the cause for that
  category, then run `lh auth login` to clear the block. The category
  table is in [auth-unattended.md](../auth-unattended.md#when-automatic-sign-in-fails).
  Do not loop on `code_rejected` or `credentials_rejected`: repeated failed
  sign-ins can lock the account.

- If MFA is server-sent (SMS/WhatsApp): `auth login` returns a pending
  checkpoint; finish with `lh auth verify <CODE> --json`, passing
  the code you received as the positional argument. A literal `--totp` only works for offline `PhoneAppOTP`
  (`--mfa-method app`).
- If a signed-in desktop browser exists: `lh auth refresh` re-extracts
  cookies over CDP (needs a browser started with a remote-debugging
  port).
- Last resort: `lh auth import-session` with origin-bound cookie JSON
  on stdin.

## After recovery

```sh
lh course list --json        # smoke test
```

## If login itself loops or fails

See the `mfa-auth-debugging` skill (`.agents/skills/mfa-auth-debugging/`) and
`docs/auth-microsoft-sso.md`. Report credential-adjacent bugs privately via
GitHub security advisories, never in a public issue.
