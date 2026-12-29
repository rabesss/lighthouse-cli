# Best Practices — lighthouse-cli

Standards Qodo Merge checks PRs against. The full rules are in
[`REVIEW.md`](REVIEW.md).

## Secrets handling
Never print or include credentials, session cookies, TOTP codes or SAML tokens
in messages. Secrets reach disk only through `lh/store.blood`.
Exception: guided setup in `lh auth login` may show the one code Microsoft asks
for, on stderr and only in a terminal.

## --json stdout contract
Under `--json`, stdout is exactly one JSON document. Everything else goes to
stderr.

## Remote writes
Send a write once. Report `unknown_outcome` when a sent write has no clear
result.

## MFA correctness
SMS/WhatsApp codes are server-sent on `BeginAuth` (a literal `--totp` cannot
match; use `auth login`, then `auth verify`). Offline `PhoneAppOTP` codes are
valid pre-provided. Resume a pending session only when its method matches.

## C layer
`lh/native.c` only binds libraries. Check lengths, and free resources on every
error path.

## Dependencies
Pin versions and checksums; flag suspicious package names.
