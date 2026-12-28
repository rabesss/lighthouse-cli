# Design decisions

How `lh` behaves and why. [README.md](../README.md) documents usage. `lh`
replaced a Python CLI on 2026-12-28; "the reference" below means that program,
kept at the tag `python-final`.

## Decisions

### D-02: Verified toolchain and isolated native build

**Decision:** Use Blood 0.0.23, checked against its published checksum. Blood
rejects absolute or symlinked include and library paths, so `scripts/build.sh`
copies the headers and `.so` files into a private staging folder. Keep 6 GB
free for a build.

### D-03: Blood application logic, narrow C bindings

**Decision:** Application decisions, command/help handling, workflow state,
projections, validation, JSON and errors stay in Blood. C is restricted to
native library bindings:

- **libsoup 3 / GLib / GIO** for certificate-verified HTTPS (system trust
  store, no redirects, no proxy for local CDP), local CDP WebSocket and
  loopback HTTP discovery.
- **OpenSSL libcrypto** for AES-256-GCM sealed envelopes, PBKDF2-HMAC-SHA256
  passphrase keys, CSPRNG bytes and constant-time helpers.
- **libsecret / Secret Service** for the opt-in OS keyring key source.
- **libxml2** for HTML/DOM parsing and XPath without executing page scripts.
- **Blood standard library** for JSON, strings, filesystem, arguments and
  process I/O.

No Python, Node, old CLI or Python sidecar runs as part of the new CLI.
`auth refresh` uses direct loopback CDP discovery and WebSocket extraction
instead of spawning the optional old `browser-harness` helper. The executable
has no subprocess fallback.

### D-04: New `lh` command interface

**Decision:** The executable is `lh`. Commands are grouped by the object or
workflow, with risky role-specific actions under explicit `instructor` and
`student` groups. The README lists the old and new names.
The planned groups are:

```
lh auth login|verify|mfa-methods|status|refresh|import-session|totp setup|totp remove
lh config course setup|list|add|remove|reset
lh semester list
lh course list|sections|group-categories|groups
lh content show|download|sync
lh download|sync                       (aliases for content download|sync)
lh grade list
lh announcement list
lh calendar list
lh quiz list|show
lh assignment list|submit
lh submit                              (alias for assignment submit)
lh assessment quiz list|show COURSE [QUIZ]
lh assessment assignment list|show COURSE [FOLDER]
lh survey list|show
lh checklist list|show|items
lh discussion forums|topics|posts|post
lh classlist
lh student assignment history
lh student attempt start|page|answer|next|previous|submit|verify|forget|images|status
lh instructor quiz questions|attempts|create
lh instructor assignment create|submissions|feedback draft
lh instructor preview start|page|reconcile|status|answer|next|submit|abandon
```

Summary reads and detailed assessment records use separate role-neutral
leaves: `quiz list|show` and `assignment list` keep the summary/workflow
projections, while `assessment quiz list|show COURSE [QUIZ]` and
`assessment assignment list|show COURSE [FOLDER]` expose the detailed
assessment projections for both instructor and student accounts. Other shared
role-neutral reads (`course sections|group-categories|groups`, `survey`,
`checklist`, `discussion`, `classlist`) replace duplicated
`student`/`instructor` read spellings. Role groups do not grant permissions;
Brightspace enforces the account's actual role. Aliases `lh download`,
`lh sync` and `lh submit` are listed in root help for the corresponding new
workflows. No aliases for old spellings are added; the usage guide maps every
old workflow. Help marks each leaf as read, local write, or remote write, and
documents guarded remote writes.

**Reason:** The user asked for a discoverable redesigned interface without
requiring old script compatibility. Objects stay together and risky actions
stay role-explicit. The assessment split avoids giving `quiz show` or
`assignment show` two incompatible projections while keeping detailed
assessment reads role-neutral.

### D-05: Separate state, download root and environment

**Decision:**

- Config/state root: `~/.config/lh`, override `LH_CONFIG_DIR`. Use private
  `0700` directory and `0600` sealed/config files. New files live only under
  this root (`session.json`, `credentials.json`, `mfa_pending.json`,
  `authenticator.json`, `course-config.json`, renewal state and per-quiz
  attempt/preview cursor files).
- Default download root: `~/Downloads/lh`. New manifest file:
  `.lh-manifest.json` in each course directory, with equivalent metadata
  semantics to the old `.lighthouse.json` manifest and its own schema/version.
- Never silently read, migrate, overwrite or delete old state: old config dir
  `~/.config/lighthouse-cli`, old download root `~/Downloads/lighthouse`, old
  `.lighthouse.json` manifests, old cookies/credentials/pending MFA/TOTP
  secrets, course config, attempts, previews and receipts stay untouched. If a
  legacy `.lighthouse.json` is detected in a target course directory, fail
  closed and tell the user to choose a new output directory.
- The only production `LH_` environment names are `LH_CONFIG_DIR`,
  `LH_USERNAME`, `LH_PASSWORD`, `LH_MFA_METHOD`, `LH_SECRETS_PASSPHRASE`,
  `LH_CDP_PORT` and `LH_MAX_DOWNLOAD_BYTES`. Old `LIGHTHOUSE_*` variables are
  ignored so a user's old environment cannot silently point the new CLI at old
  state. `LH_PASSWORD` is an environment option only; passwords are never
  accepted on the command line.

**Reason:** The promise allows separate state and forbids silently importing or
overwriting old state. Separate filenames and environment names make that
boundary testable.

### D-06: Human output, JSON contract and exits

**Decision:**

- Every leaf accepts `--json` as a leaf option. Human output is concise and
  uses aligned plain-text tables; there is no optional Rich dependency.
- With `--json`, stdout contains exactly one valid JSON document on success or
  failure. Prompts, confirmations, progress, warnings and diagnostics go to
  stderr. `--help` remains human-readable.
- Native stricter confirmation stream rule (feedback draft): native writes all
  prompt bytes, including the trailing space after `[y/N]:`, to stderr only and
  emits no prompt byte before stdout JSON or human output (interactive JSON
  stdout begins directly with `{`; human cancellation stdout is empty). The
  Python reference's Click `input(" ")` prompt space on stdout is a reference
  quirk asserted independently and is not imitated by native.
- Success envelope: `{"ok":true,"data":...}`.
- Failure envelope: `{"ok":false,"error":{"code":"<stable_code>",
  "message":"<safe_message>"}}`, with optional `"details":{...}` for
  structured non-secret fields such as unanswered questions, opening time or
  cancellation/outcome status. Stable codes cover usage, validation, storage,
  auth/MFA, session expired, permission, network, refused, cancelled and
  unknown write outcome.
- Exit 0 on success, 1 on failure. Human usage errors exit 2 with diagnostics
  on stderr. JSON usage errors exit 1 with a generic parseable error and never
  echo the rejected value. Runtime errors never print tracebacks.
- JSON is strict: no NaN/Infinity, bounded safe strings, allowlisted fields,
  never secrets. All old automation capabilities (IDs, counts, paths,
  outcomes, recovery fields) are preserved under the new envelope; the guide
  maps old shapes to new shapes.

**Reason:** The user asked for documented machine-readable output on success
and failure with distinct exits; this keeps old JSON safety contracts while
using the approved envelope shape.

### D-07: Fail-closed opt-in gates for high-risk real writes

**Decision:** Three real-write families require a clearly named CLI opt-in
flag, default OFF:

- Real file submission: `lh assignment submit ... --allow-real-submission`
- Real assessment shell creation: `lh instructor quiz create ...` and
  `lh instructor assignment create ... --allow-real-assessment-create`
- Real graded attempt state changes: `lh student attempt start|answer|next|previous|submit ... --allow-real-graded-attempt`

Rules:

- Without the named flag, the real action fails with a safe error before
  reading the submission file, opening credentials, touching cursor state or
  sending a network request.
- `--dry-run` still works without the opt-in flag and performs no remote write
  or local state mutation. Read-only commands (`page`, `verify`, `status`,
  `images`) and local-only `attempt forget` do not require the opt-in flag.
- Existing confirmations remain: non-TTY real writes also require `--yes`
  (or interactive TTY confirmation on stderr); `--yes` alone does not satisfy
  the opt-in gate. Dry runs need no `--yes`.
- There is no environment variable, config key, URL redirect, hidden default or
  runtime bypass for these gates. Shipped help must name the flags.
- Experimental instructor previews and draft-only assignment feedback keep
  their existing role, confirmation, `--yes`, dry-run, preflight, readback and
  no-replay guards. They are not graded attempts, real submissions or
  assessment-definition creation, so no extra opt-in flag is added now; this
  is recorded as a reviewable choice.

**Reason:** The user's hard limit requires fail-closed opt-in for these three
dangerous categories while preserving confirmations and dry runs.

### D-08: Preserved safety invariants

**Decision:** Preserve and port the following behavior, not just command
shapes:

- Origin-bound sealed cookies, exact cookie names, private files, symlink
  rejection, passphrase or keyring key source selection, legacy safe handling
  only in new state, read-only clients never migrating/renewing/writing.
- Pure-HTTP Microsoft SSO (with optional loopback CDP refresh), method-specific
  MFA semantics: SMS/WhatsApp server-sent two-step checkpoints, offline app
  TOTP, codeless voice/push polling, stored `PhoneAppOTP` opt-in renewal with
  breaker, cross-process lock, step reservation and no reused TOTP steps.
- Only replay-safe reads on the built-in connection recover from expiry; POST
  and assessment writes never replay; CSRF protection from the homepage; one
  write attempt and unknown-outcome reporting after dispatch.
- Bounded projections, strict finite JSON, redaction of secret-shaped text and
  URLs, fixed safe local errors.
- Downloads/sync: fail-closed trustworthy semester scope when course omitted,
  path traversal/symlink/bounds safety, max download bytes, atomic writes,
  manifests, orphan reporting without deletion, incremental skip checks that
  rehash local bytes, dry-run writes nothing, force semantics.
- Assignment submission: folder type refusal before reading the file,
  resolution/confirmation rules, multipart single send, unknown outcome.
- Assignment feedback: strict UTF-8/65536-char input, individual unpublished
  target preflight, draft-only payload, re-preflight after confirmation,
  readback verification, draft never published or shown to learner, comment
  never printed.
- Instructor preview and learner attempt: sealed account-and-origin-bound
  cursors, one active preview per quiz, reconcile/recovery, one operation at a
  time, actual page/script-derived form and RPC requests without executing
  scripts, readback verification, forward-only/previous rules, timed attempt
  countdown/server clock/auto-submit behavior, question media rules, and no
  automatic replay of uncertain writes.
- Roles remain permissions enforced by Brightspace; selecting a group never
  grants a role; 403 stays a permission/closed error, not an empty success.

### D-10: Storage and crypto formats

**Decision:** Use Blood/C primitives with explicitly versioned formats:
AES-256-GCM authenticated envelopes with random nonce and authenticated
associated data tying each artifact to its purpose and origin; passphrase key
derivation PBKDF2-HMAC-SHA256 with random salt and bounded recorded iteration
count; keyring entry stores a random key protected by Secret Service; cookie
metadata allowlisted; MFA pending and attempt/preview cursors versioned and
sealed with the same store key. Strict finite JSON parsing and owner-only
atomic writes apply to all state. TOTP uses RFC 6238/4226 rules with secret
validation and no echo. Keep secret values out of error strings, logs, JSON and
filenames.

**Reason:** Mirrors reference cryptographic and storage safeguards using the
proven OpenSSL/libsecret stack while allowing a clean new format/version.

## Current behavior

### Boundaries, output and state

- `lh` is the native Linux x86-64 executable. Application decisions, command
  and help handling, workflow state, projections, validation, JSON and errors
  live in Blood (`lh/`); C (`lh/native.c`) is limited to narrow
  bindings for libsoup/GIO/GLib, OpenSSL libcrypto, libsecret, libxml2, file
  modes, locks and image writes. No Python, Node or old `lighthouse` process
  runs at runtime; the shipped executable starts and serves help/version with
  `PATH=/nonexistent-bin`.
- State and defaults are separate from the old CLI: `LH_CONFIG_DIR` (default
  `~/.config/lh`, mode 0700; files 0600), new `~/Downloads/lh` download root and
  `.lh-manifest.json` manifests, and `LH_*` environment names. Old
  `~/.config/lighthouse-cli`, `~/Downloads/lighthouse`, `.lighthouse.json`
  manifests and `LIGHTHOUSE_*` settings are ignored and left untouched.
  Sealed state includes `session.json`, `credentials.json`,
  `mfa_pending.json`, optional `authenticator.json`,
  `learner-<course>-<quiz>.json` and `preview-<course>-<quiz>.json`;
  `course-config.json` and `renewal.json` hold non-secret config/breaker
  state; per-artifact locks are owner-only. Sealed envelopes are
  purpose/origin-bound (learner cursors also account- and schema-bound);
  writes reject symlink/unsafe paths and use durable atomic replace. Missing
  config/download parent directories tolerate concurrent creation by accepting
  only a real `.Dir` after a non-following stat; symlinks and non-directories
  stay rejected, and image downloads keep equivalent EEXIST retry and private
  symlink/FIFO guards.
- The built-in origin is fixed to `https://lighthouse.manipal.edu`. Production
  sources expose no base-URL, redirect or TLS-verification override and no
  environment/config bypass of safety gates.
- `--json` prints exactly one JSON document on stdout: success
  `{"ok":true,"data":...}`; runtime failure
  `{"ok":false,"error":{"code":"...","message":"..."},"details":...}` with
  `details` optional. JSON usage errors exit 1 with a fixed generic error that
  never echoes the rejected value; human usage errors exit 2 on stderr. Runtime
  success exits 0 and failure exits 1. Prompts, confirmations, warnings,
  progress, diagnostics and errors go to stderr; secrets never appear in
  output, logs, JSON or filenames; JSON is strict finite JSON.
- Version/help and command groups follow D-04; summary reads stay under
  `lh quiz` and `lh assignment`, detailed role-neutral records under
  `lh assessment quiz` and `lh assessment assignment`, and role groups do not
  grant permissions. `lh student attempt` exposes start/page/answer/next/
  previous/images/submit/verify/forget/status; `lh instructor preview` exposes
  start/page/reconcile/status/answer/next/submit/abandon; `--help` is available
  on every catalog leaf and documents the guarded flags on their leaves.

### Opt-in gates and confirmations

Three high-risk write families require a named flag, default OFF; the flags are
native-only (the Python reference has no equivalent):

- `lh assignment submit` real upload: `--allow-real-submission`.
- `lh instructor quiz create` and `lh instructor assignment create`:
  `--allow-real-assessment-create`.
- `lh student attempt start|answer|next|previous|submit` real graded attempt
  writes: `--allow-real-graded-attempt`.

Rules:

- A real write without the named flag fails closed with a fixed safe error
  before opening credentials/session, touching cursor/state or sending any
  network request. Ordinary argument/path parsing may run first (`--file`
  path/stat without reading contents for submission; `--answers` parse for
  answer; option validation for creation). Non-TTY runs without `--yes` are
  refused/cancelled before the opt-in refusal; on a TTY a missing opt-in refuses
  before any confirmation prompt. `--yes` alone does not satisfy the opt-in.
- `--dry-run` works without the opt-in and never performs a remote write or
  local state mutation. Attempt and assessment-create dry-runs stay local
  without credentials or network; `assignment submit --dry-run` resolves the
  destination with read-only lookups without reading/uploading the file or
  writing state. Dry-runs need no `--yes`.
- Read-only `student attempt page`, `verify`, `status`, `images` and local-only
  `forget` are not gated by `--allow-real-graded-attempt`; `forget` keeps its
  own confirmation/`--yes` requirement.
- Experimental `instructor preview` actions and draft-only assignment feedback
  keep their existing confirmation, `--yes`, dry-run, role, preflight,
  readback and no-replay guards; they do not require the three opt-in flags.
  `preview abandon` has no `--dry-run` in the reference, so both CLIs return
  the same sanitized usage error for it.
- There is no environment-variable, config-file or URL bypass; lookalike
  `LIGHTHOUSE_*`/foreign config files are ignored and left unchanged.
  Confirmations remain on real runs: non-TTY requires `--yes`, TTY prompts on
  stderr identify the operation and its graded/final effect where applicable,
  and decline/EOF cancellation makes no remote write.
- Native TTY stream framing intentionally differs from the reference Click
  quirk: native writes all prompt bytes, including the trailing space after
  `[y/N]:`, to stderr only and emits JSON stdout starting directly with `{`;
  reference Click writes one prompt space to stdout (and one space to human
  cancel stdout). For learner cancellations native emits the failure envelope
  with `details.cancelled=true` and a space before `Operation cancelled...` on
  stderr, while the reference emits `{"cancelled":true}`, no inserted space and
  one stdout space on human decline. Tests assert each target's exact framing;
  these are deliberate differences.

### Recovery and uncertain writes

- Each learner attempt cursor is sealed, origin/account/quiz-bound and written
  0600 atomically under an exclusive nonblocking per-quiz lock. One operation
  runs at a time. Before a write dispatch the CLI seals intent/uncertain state
  (start/answer/next/previous/submit) and keeps known attempt/page/tab identity.
- There is no automatic replay of any uncertain write. Ambiguous or unverified
  outcomes leave `uncertain/<operation>` (for example `uncertain/start`,
  `uncertain/answer`, `uncertain/submit`) and refuse dependent writes until
  settled explicitly by page/verify/start recovery. Page/verify reads settle
  supported states without replaying writes; session expiry is not masked as
  unknown; account mismatch/forbidden checks preserve cursor bytes, mode, mtime
  and state. Refusals before dispatch preserve the active cursor, and the
  unanswered-submit refusal restores it.
- A damaged or altered saved attempt is refused locally: `lh` sends nothing and
  leaves the file as it is. The reference replaced it with a new attempt.

### Timed attempts

- The server deadline is saved with the clock difference to the server. The
  countdown may end slightly early, never late. After time is up on a
  quiz that submits itself, page, answer, next, previous, submit, images and
  start are refused; `start` checks the sign-in first.
- `attempt verify` picks up extra time. A timed write with an unknown result
  points to `verify`.
- If the quiz settings say there is a limit but the timer page says there is
  none, `start` stops with an error and keeps the attempt, instead of treating
  it as untimed.
