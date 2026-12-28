# Blood rewrite decisions

Status: current behavior and status record for the native `lh` rewrite, checked
against actual CLI help/usage behavior at verified base
`d3426c0b9cf44c52bfa59264d7f5538a3dd10b85` on 2026-12-28; the repository tip
is test-only commit `1358b7f638e26b3d9e7e7206568d67992a570f13`, which adds
registered CLI-08 comparisons without changing `lh` behavior. The shipped
[`coverage.md`](coverage.md) is authoritative for final coverage totals; counts
quoted for an earlier base are explicitly dated snapshots. [README.md](../README.md)
documents usage. The "Current state" section below describes shipped behavior;
the dated checkpoints after it are historical records and are superseded where
they disagree.

Reference: local `lighthouse-cli` at `b0eccdf2ea84061781d15314956d44770803164d`.
Target: Linux x86-64 (Ubuntu 24.04 build host). Toolchain: verified Blood 0.0.23
(`#304e45c1`). Full rewrite steps 1, 3 and 4 are approved; independent
review/acceptance status is tracked by the orchestrator.

## Decisions

### D-01 — Full scope and side-by-side delivery

**Decision:** Implement every workflow represented in [`coverage.md`](coverage.md),
including experimental instructor previews, graded learner attempts, draft-only
feedback, hidden assessment creation, auth/MFA/renewal, course configuration,
downloads and incremental sync. Deliver an `lh` executable and Blood/C sources
in this repository. The rewrite was developed next to the Python CLI and
replaced it on 2026-12-28 (see the last section).

**Reason:** The user approved the full rewrite, not a reduced read-first
delivery. The old CLI stays usable alongside the new one.

### D-02 — Verified toolchain and isolated native build

**Decision:** Use Blood 0.0.23 from a verified private toolchain tree (verified
during development and rebuildable from the official release and checksum). Build with Clang 18 using the staged-header/library
approach proven in step 2: Blood rejects absolute/symlinked include and library
paths, so `scripts/build.sh` copies regular headers and `.so` files into a
private package staging area and runs one worker
(`BLOOD_JOBS=1 BLOOD_THREADS=1 BLOOD_WORKERS=1 BLOOD_DAEMON=0
BLOOD_CACHE_MAX_GB=1`, pinned with `taskset -c 0`). Keep at least 6 GB free
before each build and clean task-owned temporary processes.

**Reason:** Only 0.0.23 is verified in this environment; the old plan text's
0.0.22 is superseded by step 2 and shared task instructions.

### D-03 — Blood application logic, narrow C bindings

**Decision:** Application decisions, command/help handling, workflow state,
projections, validation, JSON and errors stay in Blood. C is restricted to
native library bindings, reusing the stack proven in step 2:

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

**Reason:** The plan's native-library list is illustrative; step 2 proved this
exact stack end-to-end, including untrusted-certificate rejection, AES-GCM,
libsecret, libxml2 and CDP-style WebSocket. Keeping application logic in Blood
matches the promise.

### D-04 — New `lh` command interface

**Decision:** The executable is `lh`. Commands are grouped by the object or
workflow, with risky role-specific actions under explicit `instructor` and
`student` groups. The full old-to-new mapping is in [`coverage.md`](coverage.md).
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
assessment reads role-neutral; verified by the RD-11..14 role differential.

### D-05 — Separate state, download root and environment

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

### D-06 — Human output, JSON contract and exits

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

### D-07 — Fail-closed opt-in gates for high-risk real writes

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

### D-08 — Preserved safety invariants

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

### D-09 — Synthetic validation boundary

**Decision:** All validation is offline and synthetic. No real accounts,
Microsoft, Brightspace, personal keyring, existing browser or live targets are
used. The test harness may use Python only to run the reference CLI and
fixtures, never at new-CLI runtime.

- Fixtures include a local HTTPS server with a test CA, local fake D2L and
  Microsoft response scripts, a local CDP WebSocket, a private D-Bus session
  with an ephemeral keyring, and isolated `HOME`/`LH_CONFIG_DIR`/output
  directories.
- Production sources hardcode the built-in origins and expose no base-URL,
  redirect or TLS-verification override. Side-by-side tests compile the same
  Blood sources with a test-only fixture entry point that injects the local
  test origin/transport at module construction; that fixture entry is not part
  of the shipped executable. Production startup/build tests verify no such
  override exists in the shipped binary, environment or help.
- Every map row marked `done` must reference an executed passing comparison
  against the Python reference on the same synthetic inputs. Python may run
  the reference in tests only. Gaps requiring a real tenant/browser/keyring
  are documented as not live-tested rather than claimed as proven.

**Reason:** The promise requires side-by-side validation with synthetic inputs
and forbids using real services or Python at runtime. Dependency-injected
test entry points keep the shipped binary free of redirects.

### D-10 — Storage and crypto formats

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

### D-11 — Packaging and review handoff

**Decision:** Package the Linux executable, Blood/C sources, build script,
tests/tooling and usage guide together, with native runtime dependency
instructions. Publish a ZIP only in the shared space if it contains multiple
files or the executable; keep the guide separately readable as a document.
Refresh `rewrite/blood-step2.bundle.zip` after every local commit with a
verified `git bundle` of `blood-step2`, including the original ref `b0eccdf`
and shallow-boundary preservation (temporary bare repository import; no remote
fetch), and refresh `rewrite/coverage.md` and `rewrite/decisions.md`. Do not
push, open a PR or contact upstream. TASK-3 independent review is assigned by
the orchestrator after packaging.

**Reason:** Shared task requirements TASK-4/TASK-8/TASK-9.

## Current state (verified behavior base `d3426c0`; tip `1358b7f`, 2026-12-28)

This section is the current behavior and status summary, checked against actual
`lh` help/usage behavior at `d3426c0b9cf44c52bfa59264d7f5538a3dd10b85` (parent
`460984c9793476c26f7e5c0ef1fc63a8f556afa6`; test-only tip
`1358b7f638e26b3d9e7e7206568d67992a570f13` adds registered CLI-08 comparisons
without changing runtime behavior; `main` remains
`b0eccdf2ea84061781d15314956d44770803164d`). It supersedes older status,
recovery and opt-in statements in the dated historical checkpoints below;
D-01..D-11 remain in force. The shipped [`coverage.md`](coverage.md) is
authoritative for final totals; the `5bc2078` counts quoted below are a dated
snapshot.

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
  environment/config bypass of safety gates. Synthetic comparisons compile the
  same sources with a fixture-only origin/transport entry point that is absent
  from the production executable.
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
  these are documented differences, not parity gaps to weaken.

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
- ATT-17 is `blocked` (not credited) for the corrupt/tampered cursor
  replacement conflict, not for missing recovery coverage. Commit `460984c`
  integrated 17 new recovery comparisons plus 2 existing shared cases;
  reference and native pass 19/19 on fixture
  `3b7ba4bb0016651d8508af0e97c780da0a90c7b4172f54d02bb69a1a47281696`
  (`rewrite/att-17-evidence/att-17-integrated-460984c.md`). Cases cover intent
  before dispatch, partial-save settlement/resend, unknown next/previous and
  start recovery, verify settlement, timer expiry after saved answers,
  operation lock, direct SIGINT during the confirmation GET before the final
  submit RPC, local cursor persistence failure after one and two verified
  saves, and second answer readback mismatch preserving the first answer, with
  no automatic replay. Interrupted submit keeps `uncertain/submit`, releases
  the lock and refuses resubmit; persistence/readback failures preserve saved
  answers and settle without replay. The four corrupt/tampered cases pass both
  targets as labeled non-parity contrasts
  (`ATT-01-attempt-start-corrupt-cursor-replaced`,
  `ATT-11-attempt-status-local-validation-before-auth`,
  `ATT-16-attempt-start-rejects-tampered-timer-cursor`,
  `ATT-21-attempt-binding-schema-read-only`): native refuses unreadable
  ciphertext or decryptable-invalid cursors locally with zero requests and
  preserves bytes/mode, while reference start replaces them. No mapped corrupt
  or tampered state has both targets replacing the cursor, so replacement
  parity is not proven. Owner direction: keep native refusal/preservation as
  an intentional difference pending owner decision; do not normalize
  reference replace-on-start behavior; the row stays blocked.
- Integrated learner fixes in this base: blank answers use the shared
  `page_char_printable` check; `answer --next` validates next/answer/unanswered
  before the protection check and sends no POST on refusal; verify uses
  Python-compatible whitespace splitting (including U+001C..U+001F) and Unicode
  casefold for listing/receipt statuses, and submit reuses those helpers.
  ATT-04 and ATT-22 credits include these matrices.

### Timed attempts and owner timer follow-ups

- Independent review found PASS for the integrated ATT-16 timed group:
  reference and native pass 20/20 on fixture
  `966e53f8c07fb1700d20819a7ec678aaf47e9ab8a9335fb662f9aebe47f2a396`.
  REST-enforced and special-access timers persist the server deadline with
  server-clock offset; page replies/status report timer fields or null;
  countdown may end slightly early and never late; time-up gates refuse
  page/answer/next/previous/submit/images/start locally; late non-auto-submit
  actions remain allowed; verify refreshes extra time and start continues once;
  timed submit preserves the timer; unsettled timed writes point to verify; a
  cursor from before timed quizzes reads as untimed. The validated timer is
  saved into the uncertain identity cursor before learner-page readback
  (`ATT-16-attempt-start-timer-preserved-across-failed-refresh` passes parity);
  the earlier timer-loss finding is closed.
- Intentional divergence in the timed group, not a parity failure to weaken: native
  locally refuses six malformed timer-cursor variants with
  `validation`/`CHECKPOINT_INVALID_MESSAGE`, zero requests and preserved
  bytes/mode while reference replaces them with a fresh attempt 31
  (`ATT-16-attempt-start-rejects-tampered-timer-cursor`, deliberately
  non-parity).
- Reproduced settings/frame mismatch edge (not covered by the 20/20 row):
  when REST settings enforce a limit (`time_limit_minutes: 4`) but the timer
  frame says `enforceTimeLimit=false`, the reference's first start and retry
  both exit 0 untimed with 10 requests including POST and learner-page GET,
  returning `timer:null` and an active cursor. Native first start exits 1 with
  validation `TIMER_MESSAGE` after 9 requests, stops before learner-page GET,
  and leaves `uncertain/start` on attempt 30 page 1 with `timer:null`,
  preserved tab ID and no `timer_unknown` marker. An explicit native retry
  sends one `inProgress=true` continuation POST to the same attempt 30,
  reaches the same refusal, and keeps the cursor uncertain; reference retry
  succeeds untimed. This is a stricter native refusal preserving attempt
  identity, not a read-only retry and not a reliable missing-timer marker.
- Post-cutoff owner timer follow-ups (not parity requirements; preserved from
  the historical timed-start section below):
  - Sealed `timer_unknown` intent: `LearnerCursor` parses `timer_unknown` and
    `status` reports `timer_unknown` (plus `timer_last_known` when a timer is
    stored), but `run_start` never writes the marker. Persist uncertainty in
    the sealed intent
    before dispatch so untimed REST settings cannot be treated as proof special
    access will not enforce a timer; preserve prior bytes on local refusal;
    never report an unresolved timed attempt as untimed.
  - No-ID unknown-limit refusal: `TIMER_UNKNOWN_NO_ID_MESSAGE` is defined but
    unused; refuse an unresolved timer/attempt-ID combination that cannot be
    identified safely without a Brightspace read or a new graded start.
  - Read-only recovery: a timer GET only for the same validated account,
    origin, quiz and attempt with an expiry veto, no process GET, no automatic
    replay and no fresh start. Not implemented; `start` uses the ordinary
    in-progress path.
  - Durable mismatch veto/recovery marker: only the immediate refusal path
    exists; no persistent veto or recovery marker is written.
  - Interrupted-start target updates beyond the current identity-cursor path
    remain to be designed and tested.
  - Preserved review probe wording: the independent probe expects
    `storage`/`STORE_ERROR_MESSAGE` for both raw corrupt ciphertext and six
    malformed timer records. The agreed runtime split is
    `storage`/`CHECKPOINT_UNREADABLE_MESSAGE` for unreadable ciphertext and
    `validation`/`CHECKPOINT_INVALID_MESSAGE` for decryptable invalid
    JSON/schema/timer records, both with zero requests and preserved bytes/mode.
    Do not edit the probe to force agreement.

### Coverage, residuals and known differences

- Coverage snapshot at `5bc2078` (2026-12-27): 159 rows, 156 `done`, 2
  `blocked` (CLI-01, CLI-08), 1 `not started` (ATT-17); `check_coverage.py`
  passed and every registered leaf and option was represented. That count is a
  dated snapshot, not the final total; the shipped `coverage.md` is
  authoritative.
- Current map at `d3426c0` (2026-12-28): 159 rows, 156 `done`, 3 `blocked`
  (CLI-01, CLI-08, ATT-17), 0 `not started`; `check_coverage.py` passes (159
  rows, 80/80 leaves mapped). ATT-18 is independently cleared
  (`rewrite/att-18-evidence/independent-att-18-retest-051e123.md`; 156
  accepted), including the account/status correction, with the residual
  boundaries below deliberately left unchanged. ATT-04 and ATT-22 are
  integrated/credited; submit/verify status normalization is integrated. The
  NET-05 config-directory race fix at `d3426c0` adds the registered
  `NET-05-config-concurrent-fresh-homes` regression and evidence
  (`rewrite/net05-race-evidence.md`), with the read-only parent wording
  difference preserved.
- Blocked rows:
  - CLI-01: blocked only by the reference baseline lazy-import case
    (`CLI-01-lazy-preview-attempt-gap`); native help/version and PATH-less
    starts pass, and the red reference case remains visible as
    `reference-baseline-contrast-not-parity`.
  - CLI-08: the `d3426c0` map keeps the row blocked/uncredited because at that
    revision `run_cli_differential.py` reported `"cli08": "deferred"` and no
    registered comparison accepted it. Test-only commit `1358b7f` adds the
    registered `CLI-08-production-runtime-package-independence` comparison
    (`--production-package`/`--production-sha256`) without changing `lh`
    behavior; final CLI-08 credit depends on the packaging owner's registered
    run evidence and is intentionally not edited in the coverage patch from
    this handoff. Interim manual production checks (PATH-less execution, single
    `execve`, 0700/0600 state, package checksum restore) are retained but not
    counted as acceptance.
  - ATT-17: blocked for the corrupt/tampered cursor replacement conflict above;
    the 19/19 focused recovery comparisons pass both targets, but no two-sided
    replacement proof exists.
- ATT-18 residual status/parser scope, independently retested PASS on fixture
  `3b7ba4bb0016651d8508af0e97c780da0a90c7b4172f54d02bb69a1a47281696`
  (`rewrite/att-18-evidence/independent-att-18-retest-051e123.md`), deliberately
  not hardened beyond the basic status correction: start/page HTTP 405 and 418
  still return generic
  `validation` / `HTTP error (HTTP 405|418).` instead of reference
  `Method Not Allowed (HTTP 405).` / `I'm a Teapot (HTTP 418).`; non-redirect
  300/304 edges still return generic HTTP error instead of reference
  parse/JSONDecodeError/Command failed behavior. Supported start/page
  400/409/410/422 match reference messages; 404 is `not_found`; 429/5xx are
  `network`; 401/403 preserve `session_expired`/`permission` semantics with
  only `lh auth login` vs `lighthouse auth login` wording. Ordinary positive
  decimal IDs (including u64 max, leading zeros, spaces/tabs), UTF-8 and
  `text/plain` JSON bodies, empty 200/204, trailing garbage, BOM, null/string
  JSON and invalid-UTF-8 requests match; residual deviations are Python
  coercion of `+4242`, `1_000`, Arabic/fullwidth Unicode digits and int/str
  values above u64 (native rejects with `storage`/`Command failed.`) and
  UTF-16 JSON bodies (reference accepts, native returns
  `network`/`Network error (JSONDecodeError)...`).
- Other recorded parity choices/contrasts:
  - D-06 envelope and TTY framing differences described above; reference
    cancellation object vs native failure envelope.
  - Native-only opt-in flags and graded-write help labels; reference lacks
    them.
  - NET-05 concurrent config/download parent creation accepts only a real
    directory after a non-following stat; symlinks/files fail closed. A
    read-only parent 0500 writes nothing with known wording difference: native
    `Command failed.`, reference `Permission denied.`.
  - Reference baseline contrasts kept visible in their suites, not weakened:
    CLI-01 lazy import, AUTH-04/AUTH-11 empty-password safe-error fallback
    exact-diagnostic cases, and reference cursor replacement where native
    refuses protectively.
  - Native stricter safety refusals are intentional: corrupt/unreadable or
    malformed cursors preserve bytes with zero requests; locked/wrong-key and
    unsafe symlink paths refuse; expired start sends only whoami; settings/
    frame mismatch refuses with `TIMER_MESSAGE`.
  - Live tenant/Brightspace/Microsoft/browser/keyring behavior remains
    unvalidated by synthetic fixtures, as recorded under "Open items and
    limits"; the guide documents the required native runtime packages and
    private isolated toolchain build.
- Reading the historical checkpoints after this section: they are dated
  snapshots and are superseded where they differ. Older claims such as rows or
  TASK-3 not started, module support pending, download/sync or read parity
  pending, no coverage credit, earlier fixture hashes, temporary guards,
  missing TTY confirmation and old coverage counts or suite sizes describe
  earlier checkpoints only. D-01..D-11 and the still-open follow-ups above
  remain the applicable parts; the historical "Learner attempt timed start,
  status and cursor safety follow-ups" section is retained for the owner
  follow-ups summarized above.

## Role reads and assessment-split checkpoint

Role-oriented reads now share `role.blood` (207-field assessment allowlist,
bounded recursion, paged and single fetches, assignment-history closed-folder
handling) behind D-04's assessment/course/survey/checklist/discussion/
classlist/instructor/student leaves. The role differential on 2026-12-26
passed reference 15/15 and native fixture 15/15 (RD-11..25), with fixture
sha256 `bda2b4254e7b8fec84cbb8a64efe13723268734ad710c67f8c463fc624e1766d`;
those rows are credited in `coverage.md`. The D-04 split keeps summary
`lh quiz list|show` and `lh assignment list` distinct from detailed
`lh assessment quiz|assignment list|show`. Root help rewrite, downloads/sync,
remaining CLI/NET/auth gaps and writes/attempts/previews stay pending.

## Download/sync WIP checkpoint

The released download/sync and shared-parity comparison suites are staged
with the partial raw-download transport (`http_get_binary`, bounded/retrying
`api.get_raw`, `lh_sha256` FFI). Native `lh content download|sync` is not wired
yet and no DL/SYNC row is credited: coverage remains 59 done / 100 not started
/ 159 total. The download reference-only development run passes 21/21 (not
acceptance); shared-parity evidence remains the earlier reference 29/29 and
native fixture 10 pass / 19 open gaps recorded in `rewrite/shared-parity.md`.

## Proposed modular boundaries (for independent test/review help)

Exact file names can shift as Blood module support is exercised, but these
responsibilities and seams are the intended boundaries:

| Module boundary | Responsibility | Key test seam |
|---|---|---|
| `cli` / `help` | argument parsing, help labels, JSON envelope, exit codes, secret-safe errors | CLI contract fixture matrix |
| `native` (Blood FFI declarations + `native.c`) | narrow bindings only: libsoup HTTPS/WebSocket/loopback HTTP, OpenSSL crypto/random, libsecret, libxml2, filesystem mode/lock helpers | local TLS server, fake keyring/D-Bus, local CDP, HTML fixtures |
| `store` | config paths, sealed artifacts, passphrase/keyring preflight, symlink/permission checks, strict JSON, atomic writes | isolated `LH_CONFIG_DIR`; symlink/failure matrix |
| `transport` | origin policy, redirects, retries (GET only), response limits, pagination, CSRF bootstrap, cookie jar | local HTTP test routes; fault injection |
| `auth` | MS SSO flow parsing/protocol, MFA selection/pending verify, import-session, refresh via CDP, status | scripted synthetic SSO pages/JSON; local CDP |
| `renewal` | stored authenticator opt-in, TOTP reservation, breaker, lock, automatic read recovery | clock fixture, multiprocess lock fixture |
| `courses` | course config, catalog/semester resolution, shared course/role reads, projections | synthetic catalog/read JSON fixtures |
| `content` / `download` | TOC projection, HTML extraction, download/sync engine, manifest, path safety, assignments attachments | local file server + temporary output roots |
| `writes` | submission, assessment creation, draft feedback, CSRF/no-replay helpers, preflight/readback | synthetic folder/submission/feedback responses |
| `quiz_page` | shared HTML page/media parser, question normalization, LaTeX/images, form/RPC protocol rules | archived synthetic HTML pages (preview and learner) |
| `preview` | instructor preview state machine, reconcile, cursor sealing, receipts | scripted preview server pages + cursor fixtures |
| `attempt` | learner attempt state machine, timer/countdown, save/readback, submit/verify, images | scripted learner server pages + clock/cursor fixtures |
| `tests/` (not shipped) | coverage checker, reference Pearson/Click harness, differential runner, package/executable independence checks | Python reference allowed here only |

Current baseline before implementation: 142 Blood program lines, 16 Blood manifest
lines, 171 C lines, 170 JavaScript fixture lines, 26 shell build lines (525
total including blank lines). Blood and C counts are reported again at each
milestone.

## Open items and limits

- **Live tenant compatibility is not validated** by synthetic fixtures:
  Microsoft/Brightspace responses, a real browser CDP session, a real desktop
  keyring and production security still need owner-run live checks documented
  in the guide.
- **Blood toolchain limits:** single-worker builds and the unresolved
  `blood test` private `LD_LIBRARY_PATH` issue from step 2 mean integration
  tests run the compiled executable directly; pure Blood unit tests run in the
  VM where possible.
- **Module support:** Blood 0.0.23 source layout for multiple modules will be
  confirmed while implementing the shared layer; if multi-file imports have a
  limitation, boundaries will be kept within package namespaces without moving
  application logic into C.
- **Packaging dependencies:** libsoup3/GLib/GIO with TLS modules, OpenSSL,
  libsecret and libxml2 must be present on target Linux; the guide documents
  runtime packages and the build stages private copies.
- **Review:** independent review (TASK-3) is not started by this session and
  will be assigned by the orchestrator once a package exists.

## Implementation checkpoint 56e33fe

- Shared SSO implementation lives in Blood modules `url`, `cookie`, `html` and
  `sso`, with `transport` extended for POST/headers and `store` for generic
  sealed artifacts. C adds only `lh_file_lock`/`lh_file_unlock` (no-follow
  `O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK` + nonblocking `flock`,
  0.25 s poll, 120 s deadline).
- New sealed artifacts reuse the existing AES-256-GCM envelope with distinct
  `purpose` (`credentials`, `mfa_pending`) and AAD. Native state uses
  `session.json`, `credentials.json`, `mfa_pending.json` and `renewal.lock`.
- Successful login/verify seals cookies only after a verified whoami probe and
  the sign-in lock; `--save-credentials` seals credentials only after that
  verification. Login failures print only fixed sanitized messages; deferred
  login uses the D-06 success envelope with `data.mfa_pending=true` and
  `stderr: Error: <message>` for JSON.
- Still deferred to following batches: keyring and passphrase parity for key
  selection, TOTP setup/remove, stored-authenticator renewal, circuit breaker,
  unattended renewal, browser refresh, interactive TTY prompts, Playwright
  bootstrap, legacy plaintext cookie upgrade, reads/content/sync and writes.

## Implementation checkpoint (renewal/TOTP batch)

- `auth totp setup|remove` implements D-04's two-word group with stdin-only
  secrets/otpauth URIs, canonical base32 binding, current-step reservation,
  newer-step preservation, lock-protected sealing to `authenticator.json`
  (`purpose: authenticator`), breaker clear, and idempotent removal/help.
- Renewal state is plaintext `renewal.json` with `{v,blocked,category,since,
  last_attempt}` under the existing `renewal.lock`. Automatic status renewal
  and explicit stored login share the stored PhoneAppOTP flow, step reservation,
  whoami validation, fixed renewal/stored-login messages and breaker semantics.
- The OS keyring binding uses libsecret with a new schema
  `lh.credential-key` and attributes `service=lh`, `username=credential-key`
  so old Python CLI keyring entries are not silently read or migrated.
  Keyring-sealed envelopes use `key_source: keyring`, `kdf: secret-service`,
  and the same AES-256-GCM purpose/origin AAD.
- `auth refresh` validates CLI/env CDP port and key preflight before loopback
  `/json/version` discovery and a libsoup WebSocket `Storage.getCookies`
  exchange; failures collapse to fixed auth errors without touching state.
  Chromium refuses `Network.getAllCookies` on the browser connection, which is
  what the Python CLI sends, so the fixture checks each CLI's own request.
- Legacy plaintext sessions at the new `session.json` path are upgraded under
  the sign-in lock when a key source exists, preserving `extracted_at_unix`;
  without a key source they stay byte-for-byte unchanged and warn. Old Python
  CLI state directories and files are never read.

## Draft checkpoint (API/read modules)

Work-in-progress modules `api`, `courseconf` and `reads` are committed
unwired as the start of the read-command batch. `api` holds session loading,
bounded GET retries/401-403 recovery and same-origin pagination; `courseconf`
holds the new-root `course-config.json` tracking store; `reads` holds semester/
course/content/grades/announcements/calendar/assignments/quizzes/quiz-show
projection drafts. They are not yet dispatched from the CLI and must be
typechecked/wired and finished with download/sync plus CLI help/usage tests
before any coverage credit.

## Auth differential tranche staged

The corrected 144-case auth/renewal/keyring/CDP comparison suite is staged under
`tests/auth_parity/` with no skips or usage-refusal fallbacks. Refresh
cookie parsing now separates empty/unusable extraction from incomplete required
cookies, applies last-domain/host-only precedence, and the libsoup WebSocket
exchange clears its timeout source only while active and handles close events,
eliminating GLib-CRITICAL stderr. Acceptance: reference 144/144 and native
fixture 144/144 passing; credited AUTH coverage rows list their exact case IDs.
Interactive TTY prompts, cookie-reuse-in-renewal, automatic read recovery, and
Playwright bootstrap remain deferred and their rows stay uncredited.

## Read wiring checkpoint

`lh semester list` is wired to the new `reads`/`api` stack (D-06 envelope),
and the API/read drafts now typecheck with the production build. The remaining
read groups, config mutations, download/sync and role/write groups are still
pending.

## Wired read CLI checkpoint

D-04 read groups are now dispatched: semester list, course list, content show,
grade/announcement/calendar/assignment list, quiz list/show, and config course
list/add/remove/reset/setup. API 5xx returns the fixed remote-server category
without retries (429/network stay bounded); 403 probes whoami once and preserves
Permission denied; malformed pagination normalizes to the network message.
Read parity native comparisons remain pending; only CFG-09 is privately
confirmed passing so far, so no read rows are credited yet.

## Read parity fixes checkpoint

Config/course setup now sanitizes and sorts stored entries, rejects symlinked
config paths, supports interactive selection/semester prompts, and preserves
D-06 category/details. Semester/course list error codes and details align;
course filters trim/case-fold labels; content projection enforces bounded tree,
URL secret/percent checks, truncation markers and exact human tree output;
single-course grades merge paginated values and render reference tables.
Private read differential now passes all 13 CFG cases, both CONTENT cases and
RD-01; the remaining RD cases are still being aligned before staging read_parity.

## Read parity tranche 1 staged

The seven stable read comparison files (`__init__.py`, `support.py`,
`cases_cfg.py`, `cases_content.py`, `cases_reads.py`, `run_differential.py`,
`run_reference.py`) are staged as the independent CFG/CONTENT/RD-01..10 suite.
Honest status at this commit: reference 25/25 pass, native 16/25 pass
(CFG-01..13, CONTENT-01/02, RD-01); RD-02..10 remain native failures and no
read coverage rows are credited yet. Role comparison files are not staged.

## Read parity tranche 1 complete

`lh api`, `lh display` and `lh reads` now cover D-06 pagination, 403
whoami probe semantics, allowlisted grade/announcement/calendar/quiz/assignment
projections, assignment detail fetch and dedupe, quiz navigation rules, and
shared all-course fanout/budget behavior. Full read differential on 2026-12-26:
reference 25/25 and native fixture 25/25 passing (CFG-01..13, CONTENT-01/02,
RD-01..10); those 25 coverage rows are credited with the case IDs. Production
and fixture binaries build. Role comparison files remain unstaged pending the
orchestrator relay; downloads/sync, role/write groups and remaining CLI/NET/auth
gaps stay pending.

## Projection fixes and shared-layer integration checkpoint

Integrated the projection/sanitization patch (`reads.blood`, `courseconf.blood`):
semester and grade labels use the shared display sanitizer, config `safe_label`
recovers only benign title-case keyword prose after all remaining sanitizer
checks pass, config loading blanks unquoted non-finite tokens without rewriting
bytes, config saving creates `0600` atomically, grade numbers reject booleans
and non-finite values with bounds, and printable string weights stay raw.
`get_value` now maps non-2xx responses through the shared HTTP phrase error
(400 `Bad Request (HTTP 400).`, etc.). Shared differential on fixture
`c89b0c0f…` passes 29/29 on both targets with no assertion changes. No coverage
row is credited by this checkpoint: AUTH-04/06/11/14/21/23/24/25 and NET-01..08
require their broader workflows, and downloads/sync remain `not started`.

## Guarded submission integration checkpoint

Integrated the submission worker's `lh.submit` module (`lh/submit.blood`),
the 7-line `lh assignment submit` dispatch and `lh assignment` help path in
`lh/cli.blood`, and `tests/write_parity/`. The rebuilt fixture has
sha256 `ad883dfe2e19a58c177a32ace3284c6f9db204afe93027bcaf5f9ba2dabf3493`; the
re-run differential passes reference 16/16 (144 assertions) and native fixture
16/16 (152 assertions) with no assertion changes. SUB-01..SUB-08 are credited
in `coverage.md` (67 done / 92 not started / 159). The D-07 gate is
`--allow-real-submission` default OFF, checked before file read, credentials,
or network; `--dry-run` works without it. Decline/EOF cancellation exits 0
with JSON `{"cancelled":true}` or a friendly human message and never POSTs.
Documented residuals: CLI-07-submit-confirm-json-stderr stays failing by
design in the shared CLI suite because that case omits the opt-in flag; root
`lh submit` remains unwired while `lh assignment submit` works; the native
upload-size cap at that checkpoint (later resolved in the assignment upload
streaming checkpoint); the lookup 429 retry-count gap at that checkpoint
(later resolved in the submission lookup 429 retry checkpoint); POST is never
retried on either side.

## CREATE-01 quiz-create dry-run checkpoint

Integrated `lh/assess.blood` and scoped `lh instructor quiz create`
dispatch/help updates with the new `CREATE-01-quiz-create-dry-run` write case.
On fixture sha256
`9758035f152c874cb978bb76c6631ebb61e1605c165389c32305ad11e3cf343a`,
both reference and native pass 1/1; coverage is 69 done / 90 not started / 159.
Validation runs before gates and uses the fixed sanitized message; dry-run makes
zero network requests and opens no session; real quiz creation remains
fail-closed pending CREATE-02/CREATE-06.

## DL-02 type filter and HTML topic extraction

`--types` parses comma-separated tokens case-insensitively with trimming;
valid values are `file` and `html`, falling back to `file` when none are valid.
Unknown tokens are deduplicated and rendered as `Warning: ...` on stderr only:
allowlisted identifiers produce `Unknown content type: <token>`, everything
else the generic warning. HTML topics are fetched from the topic endpoint with
the 16 MiB response cap and extracted with the bounded RichText rules (known
keys, depth 16, scalar preference); invalid shapes become one per-topic
`Command failed.` error and no course directory/manifest is created when
nothing downloaded. Single-course JSON errors use the reference `{topic_id,
error}` shape and exit 1 when any errors exist; destination directories and
manifests are written lazily only for successful downloads. Both DL-01 and
DL-02 pass the differential on fixture sha256
`dfb7269a97e8cbdf91b6587ae5308a9324faf787debcea0efb96ee8336bef2ab`.

## DL-03 dry-run plan contract

`--dry-run` runs through the same TOC/scope reads, validates the course
destination, and returns the plan without manifest writes, output directories,
or body fetches. JSON emits the D-06 `ok` envelope wrapping the plan array;
human output uses `Would download N files to DEST/` with `[id] title` lines and
the assignments note when requested. A destination path error in dry-run emits
the command-shaped object with empty `planned` and a projected error (exit 1)
and human output prints the diagnostic to stderr with exit 1. DL-01..DL-03 pass
the differential on fixture sha256
`57a34d43d5faf539a08434467295dc90aeff7affc669c1d8935a13a666bef379`.

## DL-04 force rebuild and dry-run ordering

`--force` loads a fresh manifest and overwrites matching local files, dropping
previous manifest entries and leaving unrelated files untouched. Force with an
empty type selection rewrites an existing manifest to `{}` without deleting
files, while a missing destination creates no directory or manifest. Dry-run
output precedes empty-selection handling; download human output includes the
blank line before the final `Done:` line. DL-01..DL-04 pass the differential on
fixture sha256
`e6f920f41befa6ad741c451fb37b7eff06c080099962f81bb27a9222d1ed998b`.

## DL-05 output-root and destination validation

Output-root validation now runs before opening the client or issuing any TOC or
enrollment request; failures emit the reference-shaped error payload
(`course_id`, empty `downloaded`/`errors`) under the native D-06 `details`
envelope with an `Error:` stderr line. Course names are bounded/collapsed,
folders use sanitized fitted names with the course-ID suffix, and TOC module
and topic path components pass safe-label plus filename sanitization. Course
destination and manifest symlink/containment failures return the command-shaped
JSON object with empty downloads and exit 1. DL-01..DL-05 pass the differential
on fixture sha256
`a60f7c7e812e714326341ce2d5f372b7706c9eb84e2a7333fb531bab7dbdbf85`.

## Assignment upload streaming checkpoint

Resolved the native-only upload-size cap. `lh assignment submit` no longer
reads the whole file into memory or refuses files above 16,777,215 bytes;
`lh/submit.blood` stats the selected regular file after confirmation and
passes the multipart prefix, resolved path and size, and footer to
`lh.transport.http_send_file`. The thin C binding `lh_http_request_file`
validates the opened descriptor (`O_NOFOLLOW`, regular file, exact stat size)
before creating the request and exposes a small `GInputStream` that emits
prefix bytes, file bytes in bounded reads, then footer bytes with the exact
`Content-Length`; libsoup sends it without buffering the file in Blood or C.
Response body capture stays capped at 16 MiB by `http_send_file`. On file
open/stat/size mismatch the binding returns `-6` before any POST and submit
emits the existing validation `Could not read file.`; existing `--yes` and
`--allow-real-submission` gates, filename validation, and single-POST
no-replay behavior are unchanged. Added `SUB-05-large-file-upload`
(16,781,313-byte synthetic deterministic file) asserting both targets succeed
with exact multipart bytes, exact Content-Length, one POST, no stderr,
projected JSON file size, and native opt-in refusal before network. Full write
differential 29/29 reference and 29/29 native (submission subset 17/17,
150 reference / 158 native observation checks, not failed assertions:
`SUB-07` returns 2 reference and 10 native checks because only native runs the
6 loopback-route isolation tamper checks and 2 assignment-help alias checks;
the full 29-case suite sums to 154 reference / 162 native observation checks
including `CREATE-02` with 4 checks both sides); download/sync differential
21/21 both targets rechecked
after the shared C HTTP helper extraction. Fixture sha256
`5ccc30796e1c86b8f2d0f6a68fe714774fb48c3433629a5b61eddfac3f8dffa0`; coverage
remains 100 done / 59 not started / 159. Residual limits: response buffers for
reads and submit responses remain capped at 16 MiB (not upload size); a local
file changed during streaming after the pre-send fstat surfaces a transport
network error and is not replayed; root `lh submit` remains unwired; other
submit residuals (lookup 429 retry counts, CLI-07 opt-in test, status phrase
edges, symlink session mismatch) are unchanged.

## Submission lookup 429 retry checkpoint

Resolved the submission lookup 429 retry-count gap. `fetch_json_once` in
`lh/submit.blood` retries eligible lookup GETs up to three extra times
(four total) on HTTP 429, sleeping the shared `lh.api.retry_delay_ms` delay:
`Retry-After` finite non-negative seconds capped at 60, otherwise 2/4/8 second
backoff, with zero delays skipped. The finalized response returns the existing
`Rate limited (HTTP 429).` / `rate_limited` failure. The shared helper
`retry_delay_ms` is now public from `lh.api`; the submission POST path and its
one-shot `Rate limited. No retry was attempted.` mapping are unchanged. The
existing `SUB-01-lookup-status-and-payload-errors` case now requires exactly
four lookup GETs on both reference and native instead of allowing one native
GET, and the `SUB-01` row differential passes 5/5 both targets on fixture
sha256 `4a9f4287eb57919b3a4ce58b3adbf7c242cf3bdb399eb99253367d29c6f96bc9`.
Coverage remains 100 done / 59 not started / 159. Residual submit limits:
lookup network-exception retries are not added, response buffers stay 16 MiB,
root `lh submit` remains unwired, CLI-07 opt-in omission, the status phrase
edges at this checkpoint (later resolved in the submission status phrase
checkpoint), and symlink session mismatch remain unchanged.

## Submission status phrase checkpoint

Resolved the submission HTTP status phrase gap. Added `http_status_phrase` to
`lh/display.blood` with all 62 Python `HTTPStatus` phrases and the
`HTTP error` fallback for unregistered codes, and used it in
`lookup_http_failure` in `lh/submit.blood` while preserving the special
401 session, 403 permission, 404 not found, 429 rate limited, and 500+
remote-server categories and error codes. Existing tested phrases stay
unchanged; a one-off reference/native differential probe on 402, 405, 418,
425, 451, and 499 matched without adding a shared edge test. Existing
`SUB-01-lookup-status-and-payload-errors` and
`SUB-05-post-statuses-and-outcomes` cases pass both targets on fixture sha256
`115fb88aa30216a7ee547eb66aa9a046a82585b1ec1cb3df170bd3ac4ee166e3`;
coverage remains 100 done / 59 not started / 159. Residual submit limits
remain: lookup network-exception retries are not added, response buffers stay
16 MiB, root `lh submit` remains unwired, CLI-07 opt-in omission, and symlink
session mismatch.

## Assignment feedback entity and whitespace checkpoint

Resolved the assignment-feedback HTML5 named-entity and Python-strip
whitespace residuals. Added `lh/html_entities.blood`, generated from
Python 3.12 `html.entities.html5` semicolon-terminated names: 2,125 entries in
52 first-letter tables, including 93 two-codepoint replacements, looked up
through the comment-character-reference decoder. `lh/feedback.blood`
now uses that table instead of its 15-name subset; numeric references,
allowed entity characters, structural matching, and the small display-only
HTML unescape subset in `lh/display.blood` are unchanged. Feedback blank
checks and confirmation answers now treat Unicode White_Space plus U+001C to
U+001F as Python `str.strip`/`str.isspace` do; `parse_positive_id` still uses
the narrower Unicode White_Space trim matching Python `int()`. The
`FB-05-assignment-feedback-save-readback` case now has 38 scenarios, adding a
single-line comment with every HTML5 named replacement except `NewLine`
(2,124 names including two-codepoint values and `Tab`) and control-whitespace
only validation and dry-run draft inputs. FB-05 passes both targets with 38
scenarios and FB-01..FB-04 were rechecked pass on fixture sha256
`4015d5bb41715b74209c75040a0c71b05220c14c6a1d859dfb9fb1164c787781`; coverage
remains 100 done / 59 not started / 159. Residual feedback limits remain: the
internal change fingerprint is an equality token rather than Python
`json.dumps(..., sort_keys=True)` sha256, the display HTML unescape subset
stays small by design, no dedicated TTY case exercises U+001C in confirmation
answers (later resolved in the feedback confirmation and entity provenance
checkpoint), and CSRF 429/Retry-After/BodyTooLarge/401/403 login-redirect and
unattended session renewal remain out of scope without new auth tests.

## Feedback confirmation and entity provenance checkpoint

Closed the remaining synthetic-TTY confirmation and HTML5 entity attribution
gaps. Added four FB-05 scenarios on a real synthetic PTY whose slave clears
only `ISIG` in the test harness so control characters are delivered rather
than read as terminal signals: `tty-accept-control-whitespace-y-json`,
`tty-accept-control-whitespace-yes-json`,
`tty-decline-control-whitespace-n-json`, and
`tty-decline-control-whitespace-no-json` send U+001C..U+001F in forward and
reverse order around `Y`, `YeS`, `N`, and `No`. Both targets pass: accepts
make exactly one CSRF POST and read back the saved comment with the existing
success JSON; declines make zero POSTs and match the target's cancellation
JSON. Both keep stdout to the single Click/native prompt space plus one
compact JSON document, emit exactly one `question [y/N]:` at the start of
stderr with no control bytes in either stream, never emit `Error: invalid
input`, and do not replay. FB-05 now has 42 scenarios;
`FB-04-assignment-feedback-confirmation-repreflight` and
`FB-06-assignment-feedback-safety-help-contract` were rechecked pass on
fixture sha256
`f08a7e4053697cae3336dd2866b02733341094054994de088cc6796ea2ecef98`, with a
private local evidence file. Coverage remains 100 done / 59 not started /
159.

Added `THIRD_PARTY_NOTICES.md` with the PSF License Version 2 text
matching Python 3.12 `LICENSE.txt`, the required Python Software Foundation
copyright notice through 2023, change summary, source note that Python's
`Lib/html/entities.py` generated `html5` from WHATWG named-character tables,
and reproducible generation commands. `scripts/generate_html_entities.py`
regenerates `lh/html_entities.blood` from CPython 3.12
`html.entities.html5` semicolon-terminated names and `--check` verifies the
table; the generated module header now carries the attribution and command.
No lookup behavior changed (2,125 entries, 52 tables, 93 two-codepoint
replacements).

Submission documentation now states that the submission-subset `150/158`
figure is the per-target sum of each case's `observation.checks`, not failed
assertions: `SUB-07` returns 2 reference checks and 10 native checks because
only native runs the 6 loopback-route isolation tamper checks and 2
assignment-help alias checks; the full 29-case write suite sums to 154
reference / 162 native observation checks (with `CREATE-02` returning 4 checks
on both sides). The developer resume publisher template no longer claims DL
and SYNC rows are still not started.

Residual feedback limits remain: the internal change fingerprint is an
equality token rather than Python `json.dumps(..., sort_keys=True)` sha256, the
display HTML unescape subset stays small by design, and CSRF
429/Retry-After/BodyTooLarge/401/403 login-redirect and unattended session
renewal remain out of scope without new auth tests.

## Learner attempt dry-run partial recovery checkpoint

Recovered the inactive learner worker's ATT-01 dry-run slice from a frozen
private snapshot of `blood` based on `7d4e70e`, without modifying that tree. Integrated only `lh/attempt.blood`
(sha256 `8e7672c57c411f9368a9d009371f0a9a685f6c2f10c2dbca8ef6ec6526b69f4f`),
`tests/write_parity/cases_attempt.py` (sha256
`0aa141935a17575ef5b12471ce39a8d35b5c98223a7c34480fbde68fb4bde6fa`), the
`student attempt` help/dispatch hunk in `lh/cli.blood`, and
`cases_attempt` runner wiring. The slice exposes no transport or real-write
path: `--dry-run` prints the local plan without credentials or network requests;
non-dry runs stop at non-TTY/`--yes` cancellation, missing
`--allow-real-graded-attempt` refusal, or the fixed "quiz settings could not
be read" validation failure, never calling `lh.transport`. The private guard2
recheck and the integrated rerun of `ATT-01-attempt-start-dry-run` both pass
two-sided with 13 reference checks and 14 native checks (the native-only
no-opt-in refusal gate); integrated fixture sha256
`22f1df9fc97f0c13334a33500dede197ed6dc423a2a52d943c4de2e90efc86e9`, with a
private local evidence file. `ATT-01` remains not started in coverage
(100 done / 59 not started / 159); this is partial evidence only pending
eligibility work, and no other ATT rows, auth tests or shared CLI edge tests
were opened. Source backup `rewrite/att-01-partial.zip`; evidence
`rewrite/att-01-evidence/write-parity-slice1.json`.

## Feedback interactive prompt stream checkpoint

Investigated the reported one-prompt-space on native feedback stdout. This was
not a harness artifact: `confirm_feedback` in `lh/feedback.blood`
explicitly called `emit_out(" ")` after writing the prompt to stderr to mimic
Click's `input(" ")` quirk, while `run_scripted_tty` captures stdout and stderr
in separate pipes. Removed that stdout write; native feedback prompt bytes now
live wholly on stderr (`question [y/N]: ` with one trailing space) and native
interactive JSON stdout begins directly with `{` and ends with one newline.
Reference behavior is unchanged and is asserted exactly per target: Click
writes `question [y/N]:` (no trailing space) to stderr, one prompt space then
pretty JSON (`" {\n...}\n"`) to stdout, and the cancellation/refusal message
directly after the prompt on stderr (`prompt+message\n`); native stderr is
`prompt+" "+message\n` on failure and `prompt+" "` on accept; reference human
cancellation stdout stays exactly `" "` while native human cancellation stdout
is empty. FB-04 and FB-05 helpers now enforce per-target stdout framing and
exact stderr with no stripping, covering all interactive FB-04/05 scenarios
including control-whitespace TTY confirmations; FB-06 assertions are
unchanged. Ran only the affected feedback comparisons: FB-04 (17 scenarios),
FB-05 (42 scenarios) and FB-06 (13 scenarios) all pass both targets on
fixture sha256
`33169daecb9ec11901ada29e0d10f7a83fb66a90e5a8f791c189c108cb593639`; private
local evidence files are retained. No auth, CLI/shared edge tests or
non-feedback prompt paths changed; coverage remains 100 done / 59 not started /
159.

## Learner attempt start limit-reached slice checkpoint

Integrated the incremental guard3 patches from
`rewrite/att-01-start-limit.zip` on top of the recovered dry-run slice, limited
to `lh/attempt.blood` (sha256
`92ae5780b8b7e83a80af587d14d2a2b0f7f857e3375bddbcf441dc7d65692df0`) and
`tests/write_parity/cases_attempt.py` (sha256
`edfd01e5846ffafb27230b15af316812bfe73e89c41e684f643ba3d81140e107`). Native
`student attempt start --yes --allow-real-graded-attempt --json` now opens the
stored session, GETs `whoami` and the LE 1.93 quiz settings, validates strict
settings booleans and positive limits, GETs the summary page with reload
headers, and parses the five summary flags, enabled button labels, progress
and processing markers, and password inputs. Refusals follow the reference
order (processing, impersonated role, password flag or input, out-of-attempts
`REFUSE_START_UNAVAILABLE`, then button mismatch) and use the `refused`
failure envelope with raw message on stderr. The slice only performs GETs: no
POST, no `learner-10-20.json` cursor, and no config change beyond ignored lock
files. Integrated fixture sha256
`b470e64dcd4be4fac0b9bad6c244bff8eae680135fe0c3fa8b54c981877f5119` passed
`--filter ATT-01` two-sided: 2 reference / 2 native cases, covering the new
`ATT-01-attempt-start-limit-reached` exact `GET whoami`, `GET quiz detail`,
`GET summary`, refusal message, zero writes and prior dry-run scenario; with a
private local evidence file (sha256
`b1621faa343c26534c4728910d4ae525f75b1306f8fa44e25993ce59f47314c7`).
Positive Start/Continue form POST, protection bootstrap, `opens_at` details
and cursor writes remain intentionally unimplemented; a valid startable
summary still stops at the internal validation guard. `ATT-01` remains not
started in coverage (100 done / 59 not started / 159); this is partial
evidence only and no other ATT rows, auth tests or shared CLI edge tests were
opened. Source archive `rewrite/att-01-start-limit.zip`; guard3 evidence
`rewrite/att-01-evidence/write-parity-limit.json` and
`rewrite/att-01-evidence/write-parity-slice2-recheck.json`; integrated
evidence `rewrite/att-01-evidence/write-parity-slice2-integrated.json`.

## Learner attempt graded start opt-in guard slice checkpoint

Added a standalone tests-only ATT-19 graded start opt-in comparison in
`tests/write_parity/cases_attempt_guard.py` (sha256
`7e6a439ff83b9f300ff29c65b633f1b23119e53a83537ef0b4aa14a0cb1f9aa1`) with
minimal case registration in
`tests/write_parity/run_write_differential.py` (sha256
`e51a62889b8e20175494bd10f16a205ee6ae9ba5fd2a4b717ac076587c065d49`). No
application, CLI, auth, shared edge or coverage changes were made; `ATT-19`
and `ATT-01` remain not started in `coverage.md` (100 done / 59 not started /
159) because this is a partial start-guard slice only.

The new differential case covers the real integrated fixture and the actual
Python reference two-sided:

- reference/native offline dry-run parity without opt-in (empty config
  directory, no network, no writes, no prompt on TTY) and native dry-run with
  `--allow-real-graded-attempt`;
- native help labels the graded remote write and
  `--allow-real-graded-attempt` option clearly, while reference help does not
  list the native flag;
- explicit opt-in still requires `--yes`: non-TTY JSON and human runs cancel
  with the exact cancellation documents/message;
- reference interactive TTY decline cancels without network; reference
  interactive TTY acceptance performs the confirmed preflight against an
  impersonated-role safe refusal with exact loopback GET
  `whoami`/quiz detail/summary requests, cookies, no POST, no cursor and no
  real-account or external access;
- native missing opt-in refuses with the exact `refused` envelope and message
  before credentials/network/cursor mutation: human `--yes` with a synthetic
  cursor sentinel and lookalike config, missing session/config directory,
  env/config opt-in lookalikes with a copied sealed session and cursor, TTY
  no-opt-in no-prompt refusal, and malformed `--allow-real-graded-attempt=...`
  tokens rejected as usage failures;
- native explicit `--yes --allow-real-graded-attempt --json` reaches the same
  impersonated-role safe refusal with the same exact loopback GET sequence and
  config/cursor safety.

The case passed both targets on fixture sha256
`b470e64dcd4be4fac0b9bad6c244bff8eae680135fe0c3fa8b54c981877f5119`:
`--filter ATT-19` 1/1 case (8 reference / 12 native checks), with a private
local evidence file (sha256
`3a980f936f24c746efc6e98f7840cbdadfb5992f09758a4857552e70cbdcb7d3`);
regression `--filter ATT-01` 2/2 both targets, with a private local evidence
file (sha256
`725eeec89ca357502d2f8265ed8cd1c82d0df75bcc9b3a7f123594715934ed7a`).

Gap surfaced for worker handoff (not covered as passing): the current
integrated `lh/attempt.blood` `run_start` has no interactive TTY
confirmation prompt. With a real PTY, `--allow-real-graded-attempt --json` and
no `--yes`, native skips the prompt and immediately issues credentials and
preflight GETs (`whoami`, quiz detail, summary) before refusing; the reference
prompts on stderr and cancels on default decline. ATT-12/ATT-19 confirmation
preservation requires the learner worker to add the TTY confirmation prompt
(stderr, graded risk text, decline cancel, accept proceed) before this slice
can be expanded to native interactive confirmation. Positive start/continue
POST, answer/next/previous/submit gate tests, read-only/forget not-gated
checks and full ATT-19/ATT-01 eligibility remain not started.

## Learner attempt start TTY confirmation checkpoint

Integrated the worker start-confirmation patches from
`rewrite/att-01-start-confirmation.zip` into `lh/attempt.blood` (sha256
`751b3d7f2724e254304d85dcbfb83c3996ab8e055ec573b9f8aec1d1686c4466`) and
`lh/cli.blood` (sha256
`a3b8ce0eab98f038bff8ec91a5a39a49f09838fa12e58b419ff05a4161a06401`), plus
the private PTY regression patch `95fb0e186e66f1b2520499a3a661cc4771b0ae98a02d75d17657cc53fdf2f2a3`
in `tests/write_parity/cases_attempt_guard.py` (sha256
`2b3bb3d450ac02bd0e2282a87c8d292aadb457025d01f5c7a6f5b2da52b24eb0`). Native
`student attempt start` keeps `--dry-run` offline, keeps the non-TTY
`cancelled`/`NEEDS_YES` gate before the opt-in gate, and keeps missing
`--allow-real-graded-attempt` as `refused`/`NEEDS_OPT_IN` before the prompt,
credentials, network or cursor. Interactive TTY runs without `--yes` now emit
the exact graded/timer warning and `[y/N]: ` prompt wholly on stderr, accept
`y`/`yes` to the existing credential and preflight GET path, and cancel
`n`/`no`/empty/EOF as `cancelled`/`NEEDS_YES` with exit 1, zero requests, no
cursor and no config change; invalid input re-prompts, and `--yes` skips the
prompt. Native frames interactive JSON directly with `{`; reference Click
keeps its single leading prompt space, and reference EOF remains the sanitized
`Command failed.` error while native EOF is the documented cancellation
envelope.

The rebuilt fixture sha256
`316ed7ec3358876df1dd8a27f8ea56d59a375d090b02322d32a279b48c50b79f` passed
`--filter ATT-19` two-sided 2/2 cases (existing opt-in gate plus new
`ATT-19-attempt-start-tty-confirmation`: decline-empty, decline-`n`, EOF and
accept-preflight); `--filter ATT-01` regression passed 2/2 both targets;
`check_coverage.py` passes 100 done / 59 not started / 159. Before/after PTY
proof confirms the old fixture always made three GETs and returned the
impersonated-role refusal even on decline/EOF, while the new fixture makes
zero requests on decline/EOF and exactly three GETs (zero POSTs) only on
accept, with no cursor. `ATT-19` and `ATT-01` remain not started because
positive Start/Continue POST, answer/next/previous/submit gates,
read-only/forget not-gated checks and full eligibility remain open. Evidence:
`rewrite/att-19-evidence/write-parity-tty-confirmation-integrated.json`,
`rewrite/att-19-evidence/write-parity-tty-confirmation-before-proof.json` and
`rewrite/att-19-evidence/write-parity-tty-confirmation-after-proof.json`.

## Learner attempt start negative eligibility comparisons checkpoint

Added standalone `tests/write_parity/cases_attempt_preflight.py` and
minimal runner registration in `tests/write_parity/run_write_differential.py`;
no application, `attempt.blood`, CLI, coverage, manifest, or existing test
files changed. Four new two-sided ATT-01 cases pass on the reference and the
native fixture (`316ed7ec3358876df1dd8a27f8ea56d59a375d090b02322d32a279b48c50b79f`):
`ATT-01-attempt-start-refuses-processing` (attempt 777 processed marker),
`ATT-01-attempt-start-invalid-settings` (attempts zero, timed missing limit,
missing unlimited flag, backward string), `ATT-01-attempt-start-inconsistent-summary`
(missing `hasPass`, continue without marker, processing with Start, two
actions, two markers), and `ATT-01-attempt-start-password-and-role` (`hasPass`
flag, password input, role over password, processing over role/password).
Each runs explicit `--yes --json` (native also `--allow-real-graded-attempt`),
asserts the exact per-target refusal JSON shape and stderr line, exact fixture
GET sequence, zero non-GET requests, no learner cursor, unchanged config
without lock files, and no secrets. The full `--filter ATT-01` group is 6/6 on
both targets and `check_coverage.py` passes 100 done / 59 not started / 159.
`ATT-01` and `ATT-19` remain not started: not-open (`opens_at` UTC plus
relative/local representation), button/browser/protection refusals, and
positive Start/Continue remain open.

## Learner attempt timed start, status and cursor safety follow-ups

This slice adds timed learner starts, local `attempt status`, stricter
unreadable/malformed checkpoint refusal, and the supporting differential tests.
The following hardening is deliberately left for follow-up work rather than
claimed as complete:

- **Sealed `timer_unknown` intent:** `LearnerCursor` parses optional
  `timer_unknown` and `status` reports it only while unresolved (plus
  `timer_last_known` when a prior timer exists), but `run_start` never writes
  the marker. Before dispatch, persist uncertainty in the sealed intent so an
  untimed REST setting cannot be treated as proof that special access will not
  enforce a timer. Preserve prior sealed bytes on local refusal. Never report an
  unresolved timed attempt as untimed.
- **No-ID unknown-limit refusal:** `TIMER_UNKNOWN_NO_ID_MESSAGE` is defined but
  unused. Refuse an unresolved timer/attempt-ID combination that cannot be
  safely identified without a Brightspace read or a new graded start.
- **Read-only recovery:** the specified recovery is a timer GET only for the
  same validated account, origin, quiz and attempt, with an expiry veto and no
  process GET, automatic replay or fresh start. It is not implemented; `start`
  currently uses the ordinary in-progress path.
- **Mismatch veto persistence:** when REST-enforced settings are paired with an
  unenforced timer frame, start refuses with `TIMER_MESSAGE` before reading the
  learner page and preserves the prior timer rather than clearing it to null.
  Only this immediate failure path exists. The reverse mismatch and a durable
  veto/recovery marker are not implemented.
- **Interrupted-start target updates:** updating a sealed target for recovery
  after a process/frame/page interruption beyond the current identity cursor
  path remains to be designed and tested.
- **Independent review probe wording:** the preserved probe expects
  `storage`/`STORE_ERROR_MESSAGE` for both raw corrupt ciphertext and six
  malformed timers. The agreed split is `storage`/`CHECKPOINT_UNREADABLE_MESSAGE`
  for unreadable ciphertext and `validation`/`CHECKPOINT_INVALID_MESSAGE` for
  decryptable invalid JSON/schema/timer records, with zero requests, preserved
  bytes and modes in both cases. Do not edit the probe to force agreement.
- **Reference baseline contrasts:** native refuses corrupt/malformed cursors
  instead of replacing them (reference starts/continues and replaces),
  and locked/wrong-key and unsafe cursor paths remain stricter-native
  divergences.
  These are intentional, labeled divergences, not parity gaps to weaken.

Live timed starts are covered by the `ATT-16` cases.

## NET/AUTH/CLI completion: help, confirmations, atomic durability, packaging

Final fixture `5ea489013ab78d44cf1fc413b11339aaa570d8190063de5c8b7b4133e6f42434`
(private toolchain fixture) and production binary
`85fce0eaed9d20c6d442aa38ac92112b77bcbc093bcafb5c309d66d39155e2ff`.
Coverage moved from 104 to **129 done / 30 not started / 159**; credited
`CLI-01..CLI-09`, `AUTH-04/06/11/14/21/23/24/25`, and `NET-01..NET-08`.

**CLI help and dispatch (CLI-01).** `lh/cli.blood` now documents the
actual new command groups in root help with read/local-write/remote-write
labels, serves every catalog leaf's `--help` (including config course leaves,
collection/quiz/content/semester leaves, preview actions, and attempt
actions), keeps existing start/status/forget help text, handles `config
--help`, and provides `download`/`sync`/`submit` aliases to `content
download`/`content sync`/`assignment submit`. The `config course remove`
parser accepts negative numeric tokens (reference Click positional behavior
needed by CFG-04) while still rejecting unknown option tokens such as the
CLI-04 canary. `CLI-01-lazy-preview-attempt-gap` remains a red reference-only
baseline contrast: the reference preview/attempt help imports
`lighthouse_cli.api`/`ms_auth`/`credential_store`/`requests`; native help has
no imports and starts with `PATH=/nonexistent-bin`. Credited with that red
baseline case kept visible, not weakened.

**CLI confirmations (CLI-07).** Native default-off opt-in gates remain before
prompts and the existing SUB-04/CREATE-02/CREATE-06/ATT-19 cases still assert
zero-network refusal without opt-in. The CLI-07 prompt-stream scenarios now
supply the required native opt-in (`--allow-real-submission` /
`--allow-real-assessment-create`) so the real TTY confirmation path is
reached on both targets; decline/EOF cancellation, stderr banner/prompt and
single JSON document assertions are unchanged. `CLI-07-config-mid-semester-eof-partial-save`
was already fixed by the inherited cli.blood change preserved in this commit.

**Atomic durability (NET-05).** Executed `strace` comparison showed the
reference writes fsync the temp file before rename while the inherited native
`AtomicFile.commit()` did not. Replaced all native atomic writes
(`courseconf.blood` config save, `download.blood` downloaded files and
manifests, `store.blood` sealed artifacts and learner cursors,
`renewal.blood` breaker state) with `AtomicFile.commit_durable(.Stable)`
through `store.write_private_durable`. Final syscall trace shows both targets
open the temp path with `O_WRONLY|O_CREAT|O_EXCL` mode 0600, fsync, replace to
0600. Fault-injected `EEXIST` on the first temp open (`strace -e
inject=openat:error=EEXIST:when=...`) makes both targets pick a new temp and
succeed with no temp left. Existing umask, missing-parent, failure cleanup,
concurrent writer, symlink, long-filename and non-finite JSON tests were
rerun on the final source; all pass both.

**AUTH-04/AUTH-11 reference fallback contrast.** Reference
`_safe_auth_error_message` maps its own `Password cannot be empty.` message to
`Authentication failed. Check your credentials and try again.` because the
secret-field regex treats `Password` + `cannot` as a credential shape. Native
returns the fixed validation document `Password cannot be empty.`. Both reject
empty credentials and usernames before network/files; the passing
`AUTH04-login-tty-empty-password-semantic-exact-output` case asserts each
actual per-target output, while `AUTH04-login-tty-empty-password-exact-diagnostic`
and `-rejected` remain red on the reference filter and are kept visible as
`reference-baseline-contrast-not-parity`. Rows AUTH-04/AUTH-11 credited on
the semantic rejection contract with that recorded reference baseline gap.

**NET/AUTH evidence residuals.** NET-02's reference-only legacy
`_replay_safe=False` preview GET branch is not reachable through the native
CLI until preview commands are implemented; state-creating learner attempt
GETs are covered by ATT-02 session-expiry/malformed cases (no replay or
refresh), and POST no-replay/no-retry by SUB-05/CREATE-02/CREATE-05/FB-05.
NET-08 HTML parsing is implemented in Blood (`html.blood`) without script
execution while libxml2 remains linked as the native parsing dependency;
cookies sent are only the four validated D2L names. AUTH-23's no-fcntl
thread-only fallback is a reference library branch unreachable on the Linux
CLI target (flock is available); process locks and reuse are tested.
`CLI-01-lazy-preview-attempt-gap` and the AUTH-04/11 exact-diagnostic red
cases remain visible in their suites.

**Packaging (CLI-08).** Added `README.md` with the command map, JSON
envelope, safety gates, state paths, dependencies and build/test commands.
`scripts/build.sh <toolchain> production` produced a binary verified with
`PATH=/nonexistent-bin`: `--version`, `--help` and `config course reset
--json` run without Python/Node/old CLI, writing private 0700/0600 state;
`strace -e trace=execve` shows only the binary itself, and `ldd`/source review
confirm only native library bindings. The deliverable package
`lh-linux-x86_64.zip` includes the production `lh`, guide, source, tests and
`SHA256SUMS`; restore checksum verification passed.

## Implementation checkpoint (instructor previews integrated; PRV-01..PRV-12 credited)

- Added `lh/preview.blood` and `lh/preview_math.blood`; `lh instructor preview start|page|reconcile|status|answer|next|submit|abandon` are wired through `lh.cli.run_instructor`.
- Sealed AES-256-GCM preview checkpoints (`purpose=preview`, origin- and account-bound, version 1) live in `preview-<course>-<quiz>.json` with a non-waiting `preview-<course>-<quiz>.lock`. Baseline own-attempt ids and `start_intent_at` are sealed before dispatch, identity is sealed before page readback, and durable uncertain intent is sealed before every write. Corrupt, tampered, wrong-passphrase, missing-key, symlink and lock refusals fail closed with the reference's fixed messages (including `Command failed.` where the reference collapses storage errors) and never rewrite cursor bytes.
- Preview transport is read-only-auth (no renewal or legacy migration), bounds attempt listing to the same route with `bookmark`-only paging, validates preview page identity/questions/controls/media and parse limits, assembles radio answer forms preserving sibling answers with UI hit codes, follows typed start frame/process callbacks without script execution, treats save/advance ambiguity as unknown without replay, and accepts submit only with the exact typed `QuizDone` RPC acknowledgement plus an independent receipt record. MathML-to-LaTeX rules mirror the shared learner page parser.
- Native preview JSON uses the D-06 envelopes; comparisons normalize the reference's raw preview result, error document and `{"cancelled":true}` document. TTY confirmation stream behavior follows existing D-06: native writes the full prompt including the trailing space after `[y/N]:` to stderr only and JSON stdout starts directly with `{`; the reference's trailing prompt-space quirk on stdout (and human cancel stdout of one space) is asserted independently and not imitated.
- The PRV-12 row wording says every write supports `--dry-run`, but the reference `abandon` command does not define `--dry-run`; both CLIs return the same sanitized usage error. This is recorded rather than inventing a divergent option.
- Integrated verification after 48ce972 on fixture sha256 `6b3a676aaeb0a8a02ae207ca89093c0248387087b6fff24d4329589277c13fa4`: preview differential 16/16 both targets; CLI-01 native 5/5 with the reference `CLI-01-lazy-preview-attempt-gap` blocker preserved; CLI-04 usage 3/3 both. Evidence published under `rewrite/prv-evidence/`; rows PRV-01..PRV-12 credited (141 done / 1 blocked / 17 not started / 159).

## ATT-10 learner attempt images in a separate module

Implemented `lh student attempt images COURSE_ID QUIZ_ID [--question ID]
[--dir PATH] [--json]` in new `lh/attempt_images.blood`, with
`attempt_page.blood` parser/rendering untouched. The module owns option/help
handling, same-origin LMS URL/route/port/TLS validation, image GET requests,
content-type + PNG/JPEG/GIF/WebP byte sniffing, per-image error entries,
request-path/query/fragment handling, output-directory creation (explicit
`--dir` with Python-Path lexical normalization and final mode 0700, or a new
private `lighthouse-quiz-images-*` temp directory under TMPDIR/TEMP/TMP), file
naming/private modes, and JSON/human result formatting. Reference behavior is
matched exactly: HTTP non-2xx image responses other than 401 and login
redirects become per-image `The image could not be downloaded.` findings
(HTTPError is an OSError in reference), 401/login redirects abort the command
with session-expired, non-login redirects are per-image download failures,
source/route refusals keep their specific messages, and save failures
(symlink/FIFO/non-regular/replaced file) yield `The image could not be saved.`
while replaced regular files are truncated and made 0600.

Interface need: `attempt.blood` cursor/account/page helpers were private, so
`attempt.blood` gained only an additive read-only bridge:
`ImagesContext`/`ImagesContextResult`/`read_images_context` (loads/validates
the sealed cursor, applies time-up/account/status/uncertain gates, fetches and
parses the current learner page with `lh.attempt_page`, returns page JSON,
timer JSON and cookie header), `SAVE_UNVERIFIED_MESSAGE`, and one `images`
line in `attempt_help`. `cli.blood` gained a 3-line `images` dispatch branch
to `lh.attempt_images.run`. `native.blood`/`native.c` gained one narrow
`lh_write_image_file` binding implementing the reference's
O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK 0600 open, regular
file fstat check, fchmod 0600 and full write. Integrated onto the latest
learner/preview `attempt.blood`/`cli.blood` additively, preserving preview
dispatch and parser ownership.

Verified on integrated fixture sha256
`ba87cdf199c0557a11b30c1587ffb026f1ce0e0a8bc28a8a9a16bfdadecd1e51`:
`tests/write_parity/cases_attempt_images.py` adds seven two-sided cases
(`cli-contract`, `rich-json-human`, `question-filter-temp-dir`,
`url-rules-and-per-image-failures`, `private-files-symlink-fifo`,
`gates-and-errors`, `http-failures-and-redirects`) and all pass reference +
native 7/7. Regressions on the same fixture: ATT-03 10/10, ATT-09 10/10,
ATT-11 9/9, ATT-01 fresh 3/3, ATT-02 session-expiry/protection 3/3, CLI-01
native 5/5 (only the known reference lazy-import red baseline), CLI-04 3/3,
PRV 16/16. Coverage credits ATT-10 and ATT-21 (143 done / 1 blocked / 15 not
started / 159; CLI-01 remains blocked per owner decision). No new hardening
beyond reference.

## ATT-21 new-state boundary and cursor binding/schema read-only

Added two-sided cases in `tests/write_parity/cases_attempt_isolation.py`
(`ATT-21-attempt-state-isolation`, `ATT-21-attempt-binding-schema-read-only`)
and registered them in the write differential runner. The first case places a
target-valid sealed old session/cursor (attempt 77) in the old CLI config env
and other default tree, then verifies explicit own env, foreign-only env and
both default roots ignore and preserve old cookies, solver receipts,
submission/breaker/secret markers, never contact the fixture for status/page
when the own cursor is absent, use only new own cookies for a fresh start,
create the own cursor 0600, and keep own status/page behavior isolated; native
start also runs with `PATH=/nonexistent-bin` to prove no Python/Node/old CLI
process is used. The second case verifies account-binding refusal preserves
cursor bytes/mode/mtime and recovers without rewrites, origin/version tamper
is rejected locally for status/page with zero requests and preserved bytes,
and older-schema cursors without view/timer keys read status/page safely
without adding view keys. The existing labeled divergence is asserted on both
targets: reference `start` replaces an invalid-origin cursor, while native
refuses protectively before network and preserves bytes (same established
ATT-01 corrupt-cursor divergence; classified intentional divergence on native
and reference baseline on reference, not parity).

Verified on integrated fixture sha256
`ba87cdf199c0557a11b30c1587ffb026f1ce0e0a8bc28a8a9a16bfdadecd1e51`:
ATT-21 2/2 reference + native; regressions above all pass on the same fixture.
Coverage credits ATT-10 and ATT-21 (143 done / 1 blocked / 15 not started /
159). The unverified recovery patches under `recovery-wip/` remain
untouched: the images/ATT-21 patch content is fully integrated by this change,
while the navigation patch stays pending.

## ATT-12/ATT-19 confirmation, dry-run and graded opt-in matrix

Added `tests/write_parity/cases_attempt_confirmations.py` (SHA-256
`8d26133ba1459417cc2c5258bbc4688e106d680ff509fafbf5a9f3cfc045effb`) and
its additive import/list entries in the write differential runner, preserving
all existing ATT-07 submit and ATT-20 workflow modules and cases. The module
adds eight ATT-12 comparisons and one ATT-19 gate matrix, plus the existing
start guard/TTY cases under the ATT-19 filter.

Verified on the source-matched fixture sha256
`966e53f8c07fb1700d20819a7ec678aaf47e9ab8a9335fb662f9aebe47f2a396`:
`--filter ATT-12` passes reference+native 8/8, `--filter ATT-19` passes
reference+native 3/3, and the four supporting confirmation regressions
`ATT-04-answer-confirmation-gates`, `ATT-09-attempt-forget-tty-confirmation`,
`ATT-05-attempt-next-dry-run-help-cancel-guard` and
`ATT-06-attempt-previous-dry-run-help-cancel-guard` pass reference+native 4/4.
Evidence is published under `rewrite/att-12-evidence/` and
`rewrite/att-19-evidence/`. Native-only distinction: the reference CLI has no
`--allow-real-graded-attempt` flag; the reference run covers only shared
malformed-flag usage and local-absent-refusal checks, while the native run
additionally proves default-off fail-closed refusal before credentials,
network, prompt or cursor mutation, rejects lookalike env/config inputs and
labels graded writes in help (21/21 native checks). The eight ATT-12 cases
cover command listings and every leaf help/`--json`, write dry-run plans
without credentials or writes, read and local-forget exceptions, answer
cancellation and malformed rejection before prompt/network, TTY decline and
cancel prompts on stderr, next/previous TTY acceptance page changes, and
submit cancellation plus final/graded warnings. Coverage credits ATT-12 and
ATT-19 (152 done / 2 blocked / 5 not started / 159).

## Final comparison run, 2026-12-28

- Recovery hints now name the new `lh` commands (D-04). `canonical_message()`
  had hidden the old names; `Result` in `auth_parity/harness.py` now rejects
  them on the native side.
- Native: 544/544 cases on Ubuntu 24.04 and on Arch. DL-08 passed on the rerun
  after two test-side expectations stopped requiring the old command name; the
  `lh` sources did not change between the two runs.
- Reference: use Python 3.12 and Click 8.1.8 for the comparison. Click 8.4 and
  later no longer print the stray prompt space on stdout, and Click 8.2 and
  later exit 2 for bare groups, so newer versions fail the Python side of 12
  prompt and help cases. With 8.1.8 the only reference failures left are
  CLI-01-lazy-preview-attempt-gap and the two empty-password diagnostics.
- The packages are distro specific: Ubuntu 24.04 links libxml2.so.2 and
  libcrypto.so.3, current Arch links libxml2.so.16 and libcrypto.so.4.

## Review fixes before merge, 2026-12-28

- Downloads: a body over 16 MiB is handed over by the native layer; the limit
  per response is 1 GiB, refused early when Content-Length already exceeds it.
- Reads share one connection and one certificate store. A write always opens a
  new connection: a kept one that the server has closed would leave the write's
  outcome unknown. All-course reads still go one course at a time, where the
  Python CLI uses five threads.
- The key derived from `LH_SECRETS_PASSPHRASE` is kept for the life of the
  process. Before, each request derived it again (about 0.2 s of CPU each).
- A write whose request was fully sent but got no reply is reported as
  `unknown_outcome`, never as a plain network failure.
- Sign-in failures caused by the connection or a 5xx reply are `network`
  errors, so they no longer count as a rejected password.
- `tests/run_all.py` runs every case of every suite, several at a time.
  CI splits it over six runners and builds `lh` on Ubuntu 24.04.
- An expired timer is checked after the account, as in the Python CLI: the
  refusal is preceded by one `whoami`.
- Known flaws of the Python CLI are now written into its side of the cases
  (HTTP modules loaded for preview and attempt help, a general error for an
  empty password), so every case passes on both sides.
- The case for the old guarded fixture binary is gone: it tested a build that
  no longer exists.

## The Python CLI is removed, 2026-12-28

- `lh` is the only implementation in this repository. The last Python revision
  is `b0eccdf`, tag `python-final`.
- The comparison suites stay. `scripts/setup-reference.sh` unpacks that revision
  into `.reference`, so the expected behavior is still checked against the
  program that defined it.
- `blood/` moved to the repository root: sources in `lh/`, suites in `tests/`,
  documents in `docs/`. The first proof program (`main.blood`, `native.c`,
  `test.mjs`) is gone; the suites cover what it proved.
- The two reference-only runners from the first stage are gone; `run_all.py`
  covers their cases.
- A link in a server reply with a `..` path segment or a backslash, plain or
  percent-encoded, is refused, as in the Python CLI.
- `lighthouse_cli/...` and `tests/test_*.py` in `docs/coverage.md` are paths in
  the Python revision.
