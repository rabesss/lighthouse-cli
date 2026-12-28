# Auth login — agent quick reference

**Full design:** [auth-microsoft-sso.md](./auth-microsoft-sso.md)

## Workflow

```bash
lh auth login --mfa-method sms
# → "Verification code sent."
lh auth verify <code>
lh auth status
```

## Rules

1. Do **not** pass `--totp` on `login` for SMS (new `BeginAuth` → new code).
2. Do **not** run `login` twice while waiting for OTP.
3. Use the code from the **latest** “code sent” message only.
4. **App/Authenticator** instead of SMS: `lh auth login --mfa-method app --totp <code>`
   completes in one step (offline TOTP — no `verify`).
