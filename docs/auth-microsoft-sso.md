# Microsoft SSO authentication

How `lh auth login` works for the MAHE tenant (`lighthouse.manipal.edu` → Azure AD SAML).

## Why this design

**HTTP-first SSO** replays Microsoft’s real endpoints (`$Config`, SAS MFA, SAML ACS). That is fast, scriptable, and matches how tools like [saml2aws](https://github.com/Versent/saml2aws) authenticate Azure AD.

**No browser.** The Python CLI could run a headless browser for the username
“Next” step. `lh` sends the same requests itself.

**One interactive command for people, two resumable commands for automation.**
In a terminal, `lh auth login` keeps the same process alive while the
user chooses a registered method and enters the code or approves the request.
For non-interactive SMS MFA, `login` then `verify` preserves the same
`SessionId` / `FlowToken`; a second `login` would send a new code.

## Architecture

| Step | Mechanism | Why |
|------|-----------|-----|
| D2L SAML init | HTTP | `GET /d2l/lp/auth/saml/login` → redirect to Microsoft |
| Load login page, parse `$Config` | HTTP | Flow tokens (`sFT`, `sCtx`, `canary`, `urlPost`) |
| Username “Next” | HTTP | Sets `esctx-*` cookies |
| Password | HTTP | `POST urlPost` with synced tokens |
| Session-pull interstitial | HTTP | Re-POST echoed `oPostParams` to `urlPost` (see below) |
| Start MFA (`BeginAuth`) | HTTP | Sends SMS or starts a voice/push approval; may save `mfa_pending.json` |
| Complete MFA (`EndAuth`) | HTTP | Code for SMS/app OTP; codeless polling for voice/push |
| Continue sign-in (`ProcessAuth`) | HTTP | Tokens only — **no `otc`** (see below) |
| “Stay signed in” (KMSI) | HTTP | POST to `/appverify` with `canary` + `hpgrequestid` |
| SAML → D2L | HTTP | POST `SAMLResponse` to ACS with redirects enabled |

## Commands

Environment (optional): `LH_USERNAME`, `LH_PASSWORD`, `LH_MFA_METHOD` (`auto` | `sms` | `app` | `call` | `push` | `choose`).

### Interactive terminal (recommended for people)

```bash
lh auth login
```

After the password is accepted, Microsoft returns the verification methods
registered on that account. If there is more than one, the CLI shows only
those methods and asks the user to choose. It then collects the fresh code or
waits for the approval, saves and verifies the D2L session, and shows useful
next commands.

### Inspect available methods without starting a challenge

```bash
lh auth mfa-methods            # human output
lh auth mfa-methods --json     # {"ok": true, "data": {...}}
```

Performs a real sign-in through the post-password stage and may submit a
KMSI/CMSI continuation, but stops before `BeginAuth`: it sends no SMS, places
no call, and triggers no Authenticator notification. It lists each method with
the `--mfa-method` spelling that selects it:

| `authMethodId` | `--mfa-method` | Code source |
|----------------|----------------|-------------|
| `OneWaySMS` | `sms` | Server-sent text (SMS or WhatsApp — Microsoft picks) |
| `TwoWayVoiceMobile` / `TwoWayVoiceAlternateMobile` / `TwoWayVoiceOffice` | `call` | Codeless call — answer and press # |
| `PhoneAppOTP` | `app` | Offline Authenticator TOTP |
| `PhoneAppNotification` | `push` | Codeless — approve in Microsoft Authenticator |

SMS uses the two-step flow because its fresh code arrives only after
`BeginAuth`; a literal `--totp` is rejected, while `--totp -` reads the new
code after the challenge. `call` and `push` are codeless and reject all
`--totp` forms. Offline `PhoneAppOTP` accepts a literal code.

### SMS / WhatsApp (two-step — for agents, scripts, and recovery)

```bash
lh auth login --mfa-method sms
# Wait for: "Verification code sent."

lh auth verify 123456   # code from THAT message only
lh auth status
```

If verify fails after MFA succeeded but before cookies were saved, run **`auth verify` again once** before starting a new `login` (KMSI checkpoint may be saved in `mfa_pending.json`).

### Pipe OTP after BeginAuth (same session)

```bash
lh auth login --mfa-method sms --totp -
# Type code when prompted (after "code sent")
```

### Offline Authenticator (app TOTP) — one step

```bash
lh auth login --mfa-method app --totp 123456
```

`PhoneAppOTP` codes are generated on-device, so (unlike SMS) a pre-provided
`--totp` is valid and login completes in a single command — no `verify` step.
An explicit `--mfa-method app` starts a fresh app flow and will not resume a
stale SMS `mfa_pending.json`.

### Stored authenticator (app TOTP) — unattended

```bash
lh auth totp setup        # once; secret from a hidden prompt or stdin
lh auth login             # no prompt
```

With saved credentials and a stored authenticator secret, `auth login`
(no `--totp`; `--mfa-method` unset or `app`) runs the same `PhoneAppOTP` flow.
The CLI generates the code itself after `BeginAuth` and sends exactly one
`EndAuth`; any rejection fails with `code_rejected` and is never retried.
It never writes `mfa_pending.json`. Read commands use the same path to sign in
again when the session expires. Setup, the security trade-off, and the failure
breaker are in [auth-unattended.md](auth-unattended.md).

### Voice call — codeless approval

```bash
lh auth login --mfa-method call
# Answer the phone and press #, then let the saved session poll:
lh auth verify ok
```

`TwoWayVoice*` never submits `AdditionalAuthData`; `verify ok` is only the
mechanical trigger that resumes EndAuth polling for the approval.

### Push approval — codeless

```bash
lh auth login --mfa-method push
# Start polling; stderr prints the number match when Microsoft returns it:
lh auth verify ok
```

`PhoneAppNotification` never sends an `AdditionalAuthData` code. `verify ok`
starts bounded EndAuth polling and prints number matching to stderr even under
`--json`/non-TTY use. Complete approval promptly; after the bounded polling
window expires, start a fresh login challenge.

## MFA session file

`~/.config/lh/mfa_pending.json` (mode `0600`) seals everything
secret with AES-256-GCM, using `LH_SECRETS_PASSPHRASE` or the OS keyring.
Sealed inside:

- Session cookies, `BeginAuth` response (`SessionId`, `FlowToken`, `Ctx`)
- MFA config URLs and selected proof (`OneWaySMS`, etc.)
- Checkpoints: `end_auth_flow` / `end_auth_ctx` after OTP accepted; `kmsi_checkpoint` before “Stay signed in”

Only `created_at` and `mfa_method` remain as plaintext metadata beside the
ciphertext.

Cleared after D2L cookies are extracted successfully. Recoverable post-EndAuth
or KMSI failures retain their checkpoint for another `auth verify` attempt;
other failures discard it so a stale flow cannot block a fresh login. An
expired-password page after MFA also discards it: resuming could only reach
the same page.

## Protocol details (why the payloads look this way)

### The Aug-2026 session-pull interstitial (`sso_reload`)

Since August 2026 the password POST for this tenant returns not the
MFA/error page but an HTTP 200 “Redirecting” page with **no forms**:

- `$Config.urlPost` → `/<tenant>/login?…&sso_reload=True`
- `$Config.oPostParams` → the entire credential form echoed back
  (including `passwd`), plus `iSessionPullType=2`, `slMaxRetry=2`

The browser’s JavaScript re-POSTs those params to `urlPost`; the real page
(`ConvergedSignIn` error, `ConvergedTFA`, KMSI, or SAML) comes back on that
second hop. Both old and new pure-HTTP clients originally lacked the hop,
which is why logins began failing with “POST credentials (unexpected
response)” — an **upstream Microsoft change**, not a regression (verified by
running the pre-change code against the live tenant: identical failure).

The client detects the markers (`is_sso_reload_page`), re-POSTs the echoed
params through the same bounded walk used everywhere else
(at most 2 re-POSTs, a conservative client-side safety cap), and the
flow recorder logs field **names only** — `oPostParams` echoes the password,
so values never reach any log.

### EndAuth vs ProcessAuth

- **EndAuth** (JSON): includes `AdditionalAuthData` only for OneWaySMS and PhoneAppOTP; voice/push poll without it.
- **ProcessAuth** (form): `flowToken`, `request` (Ctx), `login`, `canary` only — same pattern as saml2aws. Sending `otc` again here makes Microsoft return the MFA page even when EndAuth succeeded.

### KMSI / `appverify`

After ProcessAuth, Microsoft may show “Stay signed in” (`CmsiInterrupt`). The client POSTs to `$Config.urlPost` (often `/appverify`) with:

- `flowToken`, `ctx`, `LoginOptions=1`
- `canary`, `hpgrequestid` (from `sessionId`), `login` / `loginfmt`

Without `canary` and `hpgrequestid`, Azure returns `AADSTS165000` (missing user-context tokens).

### Expired password (`ConvergedChangePassword`)

When the password has expired, Microsoft answers ProcessAuth (or the
credentials POST) with an “Update your password” page: `$Config.pgid`
`ConvergedChangePassword`, `stsErrorCode` 50055 (50144 for an on-premises
password), `urlPost` `/common/SSPR/End`, and no form. The walk stops there
and reports the expired password; it never submits that page. A page without
a readable code is reported as 50055. If `$Config` doesn't parse, the page
isn't recognised and the old generic error is shown.

### SAML ACS

POST `SAMLResponse` (and `RelayState` from the HTML form) to D2L’s ACS with
automatic redirects disabled. Each same-origin redirect is validated and
followed manually so the SAML body is never replayed to an untrusted target.

## What we intentionally do not do

| Approach | Why not |
|----------|---------|
| Full-browser SSO for the whole flow | Slow, brittle for agents/CI; HTTP covers MFA and SAML. |
| `auth login --totp CODE` for SMS | Starts a new `BeginAuth` and invalidates the code from the previous run. |
| Second `auth login` while waiting for OTP | Same as above: new SMS, old code useless. |

## Files

| Path | Role |
|------|------|
| `lh/sso.blood` | SSO, MFA and SAML |
| `lh/cli.blood` | `auth` commands |
| `lh/store.blood` | Sealed `session.json`, `credentials.json`, `mfa_pending.json`, `authenticator.json` |
| `lh/renewal.blood` | Unattended sign-in: lock, time-step reservation, breaker |
| `lh/totp.blood` | RFC 6238 codes for the stored authenticator |

## Verification

The dated checks below were done on the real tenant with the Python CLI. `lh`
signed in there on 2026-12-28, by hand and unattended. Its tests use scripted
copies of the same pages.

End-to-end on MAHE tenant (2026-05): `auth login --mfa-method sms` → `auth verify` → `auth status` reports valid session and all four D2L cookies.

Aug-2026 upstream change (session-pull interstitial): verified with a bounded wrong-password probe that the fixed client traverses the `sso_reload` hop and surfaces the clean `Authentication failed: [50126] Invalid username or password.` error, exactly as before Microsoft’s change; the flow log shows the password POST, the interstitial (`oPostParams=1 sso_reload=1`), and the re-POST with field names only.
