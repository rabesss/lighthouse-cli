# AGENTS.md

Guidance for AI coding agents and reviewers. People should follow it too. The
review rules are in [`REVIEW.md`](REVIEW.md); build and test commands are in
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Project

`lh` is a native Linux x86-64 command-line tool for the D2L Brightspace LMS at
`lighthouse.manipal.edu`, written in Blood 0.0.23 with a small C layer. Sign-in
is Microsoft Entra SSO over direct HTTPS requests; no browser is needed.

## Architecture

- `lh/main.blood`, `lh/cli.blood`: entry point, command dispatch, help, output.
- `lh/transport.blood`, `lh/api.blood`: HTTP, redirects, sessions, retries.
- `lh/sso.blood`, `lh/totp.blood`, `lh/renewal.blood`, `lh/refresh.blood`:
  Microsoft sign-in, authenticator codes, unattended sign-in, browser cookies.
- `lh/store.blood`: the only owner of sealed files (AES-256-GCM; key from
  `LH_SECRETS_PASSPHRASE` or the OS keyring).
- `lh/reads.blood`, `lh/download.blood`, `lh/submit.blood`, `lh/assess.blood`,
  `lh/feedback.blood`: course reads, files, submissions, instructor writes.
- `lh/attempt*.blood`, `lh/preview*.blood`: quiz attempts and previews.
- `lh/native.c`: library bindings only. No application decisions in C.

## Working in Blood

Use the [staged build commands](CONTRIBUTING.md#build-and-test), not
`blood test` at the repo root. After setup, list a test file with
`bash scripts/build.sh "$T" test --list attempt_tests.blood`. Drop `--list`
to run it. Use the filename alone because staging flattens `lh/` and `tests/`.

- Follow `blood guide naming`: snake_case files, functions and fields,
  UpperCamel types and variants. Put command tests in `tests/*_tests.blood`;
  small unit tests can live next to the function they exercise.
- Keep helpers `priv` within their namespace. Mark exports `pub` explicitly:
  unmarked definitions are public in Blood 0.0.23. The compiler checks
  visibility, ownership and the services declared in `needs` and `provide`.
- `lh/package.blood` limits FFI imports to `lh_*`. Keep the C interface in
  `lh/native.blood`; the compiler does not enforce the bindings-only rule.

## Rules

- **Secrets:** never print, log or put into an error a password, session cookie
  (`d2lSecureSessionVal`, `d2lSessionVal`, `d2lSameSiteCanaryA/B`), TOTP code or
  `SAMLResponse`. Secrets reach disk only through `lh/store.blood`.
  The one code that may be shown is in the guided setup, where the user types it
  into Microsoft's page to register the authenticator.
- **`--json`:** stdout is exactly one JSON document,
  `{"ok":true,"data":...}` or `{"ok":false,"error":{...}}`. Prompts, progress and
  diagnostics go to stderr. Exit 0 on success, 1 on failure.
- **Writes:** a remote write is sent once and never repeated. If it was sent and
  the result is not known, report `unknown_outcome`. Real submissions,
  assessment creation and graded quiz changes stay off without their
  `--allow-real-...` option.
- **MFA:** SMS and WhatsApp codes are sent by the server on `BeginAuth`, so a
  literal `--totp` cannot match; use `auth login`, then `auth verify`.
  Authenticator codes (`PhoneAppOTP`) are made on the device, so `--totp` is
  valid with `--mfa-method app`. Voice calls and push approvals have no code:
  poll EndAuth without `AdditionalAuthData`. Resume a pending sign-in only when
  its saved method matches. Automatic sign-in may run
  before the first request of a command that changes something, never after a
  write was sent.
- **Origin:** `lh` talks only to the built-in HTTPS origins and has no option to
  change them.
- **Dependencies:** pin versions and checksums. Do not add unfamiliar packages.
- **Tests:** change behavior and its test together. Do not weaken a test to
  make it pass.

## Review guidelines

- **P0:** a path that can put a credential in output, an error or a plain file.
- **P0:** human text on stdout under `--json`.
- **P0:** a remote write that can be sent twice, or a sent write reported as a
  plain failure.
- **P1:** MFA logic that accepts a literal `--totp` for SMS, mixes SMS with
  `PhoneAppOTP`, or sends `AdditionalAuthData` for call or push.
- **P1:** application decisions in `native.c`, unchecked lengths or pointers in
  C, or resources not freed on an error path.
- **P1:** unpinned dependencies or downloads without a checksum.
