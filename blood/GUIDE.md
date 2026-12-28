# Lighthouse CLI in Blood — usage guide

`lh` is the native Linux x86-64 rewrite of `lighthouse-cli`. It talks to the
D2L Brightspace REST API directly and needs no Python, Node.js, or old
`lighthouse` installation at runtime.

The sections below map the old command shapes to the new interface, describe
the safety gates, JSON envelope and state locations, and explain how to build
and test the native executable.

## Build

Blood 0.0.23 is pinned for this rewrite. The binary is built by
`blood/build.sh` with a task-local toolchain directory that contains the
Blood compiler, the pinned runtime libraries, and their headers/libs:

```bash
# fixture binary used by the differential test suites
bash blood/build.sh /path/to/toolchain fixture
# production executable (toolchain/lh)
bash blood/build.sh /path/to/toolchain production
```

The script checks free space before building and copies only the Blood
sources, `native.c`, and the package manifest into the toolchain's staging
directory. Application decisions stay in Blood; `native.c` contains only
narrow bindings for TLS HTTP/WebSocket, crypto, keyring, file modes and
randomness.

The packaged executable dynamically links the standard Linux x86-64 native
libraries: GLib/GIO with the GnuTLS backend (`glib-networking`), libsoup 3.0,
libsecret 1, libxml2, OpenSSL libcrypto, and libc. Install those runtime
packages on the target (for example `libsoup-3.0-0`, `libsecret-1-0`,
`glib-networking`, `libxml2`, `libssl3` on Ubuntu/Debian), or point
`LD_LIBRARY_PATH`/`GIO_EXTRA_MODULES` at a toolchain's private dependency tree
when testing in isolation.

## Command map

Run `lh --help`, `lh <group> --help`, or `lh <group> <leaf> --help` for the
complete option list. Existing use cases map as follows:

| Old command / use case | New command |
| --- | --- |
| `lighthouse --help` / `--version` | `lh --help` / `lh --version` |
| `auth status` | `lh auth status [--json]` |
| `auth login [--user] [--mfa-method] [--totp] [--save-credentials]` | `lh auth login [--user EMAIL] [--mfa-method auto\|sms\|app\|call\|push\|choose] [--totp CODE\|-] [--save-credentials] [--json]` |
| `auth verify CODE` | `lh auth verify CODE [--json]` |
| `auth mfa-methods` | `lh auth mfa-methods [--user EMAIL] [--json]` |
| `auth totp-setup` / `auth totp-remove` | `lh auth totp setup` / `lh auth totp remove [--json]` |
| `auth refresh [--cdp-port]` | `lh auth refresh [--cdp-port PORT] [--json]` |
| `auth import-session` | `lh auth import-session [--json]` (JSON on stdin) |
| `config courses` | `lh config course list [--json]` |
| `config courses --add/--remove/--reset` | `lh config course add COURSE [--semester LABEL] [--json]`, `remove COURSE`, `reset` |
| `config courses` interactive setup | `lh config course setup` |
| `courses`, `semesters` | `lh course list [--semester FILTER] [--tracked] [--json]`, `lh semester list [--json]` |
| `content COURSE` | `lh content show COURSE [--json]` |
| `grades [COURSE]` | `lh grade list [COURSE] [--json]` |
| `announcements [COURSE]` | `lh announcement list [COURSE] [--json]` |
| `calendar [COURSE]` | `lh calendar list [COURSE] [--json]` |
| `assignments [COURSE]` | `lh assignment list [COURSE] [--json]` |
| `quizzes [COURSE]`, `quiz COURSE QUIZ` | `lh quiz list [COURSE] [--json]`, `lh quiz show COURSE QUIZ [--json]` |
| `download ...` / `sync ...` | `lh content download ...` / `lh content sync ...` (also `lh download` / `lh sync` aliases) |
| `submit COURSE FOLDER --file PATH` | `lh assignment submit COURSE FOLDER --file PATH [--dry-run] [--yes] [--allow-real-submission] [--json]` |
| role reads (`instructor ...`, `student ...`, shared quiz/assignment/survey/checklist/discussion reads) | `lh assessment quiz list\|show ...`, `lh assessment assignment list\|show ...`, `lh course sections\|groups\|group-categories ...`, `lh survey list\|show`, `lh checklist list\|show\|items`, `lh discussion forums\|topics\|posts\|post`, `lh classlist COURSE` |
| `instructor quiz-create` / `assignment-create` | `lh instructor quiz create COURSE --name NAME [--layout all\|one-way] [--attempts N] [--dry-run] [--yes] [--allow-real-assessment-create] [--json]`; `lh instructor assignment create COURSE --name NAME [--instructions TEXT] [--submission-type file\|text] ...` |
| `instructor assignment-feedback` | `lh instructor assignment feedback draft COURSE FOLDER USER --file PATH [--replace-draft] [--dry-run] [--yes] [--json]` |
| `instructor quiz-questions`, `quiz-attempts`, `submissions` | `lh instructor quiz questions COURSE QUIZ`, `lh instructor quiz attempts COURSE QUIZ`, `lh instructor assignment submissions COURSE FOLDER` |
| `instructor preview` actions | `lh instructor preview start\|page\|answer\|next\|submit\|abandon\|reconcile\|status COURSE QUIZ ...` |
| `student attempt` actions | `lh student attempt start\|page\|answer\|next\|previous\|submit\|verify\|forget\|images\|status COURSE QUIZ ...` |
| `student assignment-history` | `lh student assignment history COURSE FOLDER [--json]` |

Reads accept `--json` on every leaf. `--tracked`, `--semester`, `--types`,
`--output-dir`, `--force`, `--also`, `--include-assignments`, `--assignment`,
`--attachment`, `--question`, `--dir`, `--answers`, `--next`,
`--allow-unanswered`, `--retain`, `--attempt-id`,
`--confirm-no-remote-attempt`, `--bypass-availability`, and `--replace-draft`
keep the same meanings as the covered old options.

## Output and diagnostics

- **JSON mode:** with `--json`, stdout is exactly one JSON document:
  - success: `{"ok":true,"data":...}`
  - failure: `{"ok":false,"error":{"code":"...","message":"..."},"details":...}` (details is optional)
  - usage error: fixed `usage` envelope with exit 1 in JSON mode; human usage exits 2 with empty stdout.
  Prompts, confirmations, warnings, progress, and errors always go to stderr.
- **Human mode:** concise readable output. Tables are plain aligned text;
  normal prose is preserved while control characters, secret-shaped labels,
  nested secret fields, URLs in diagnostics, and non-finite numbers are
  projected away.
- **Streams and prompts:** interactive prompts and confirmation banners are
  written to stderr; EOF/decline/KeyboardInterrupt cancel cleanly without
  sending a remote write.

## Safety gates and confirmations

- **Local writes** (`config course`, `content download`, `content sync`) do
  not need remote opt-ins. They write only under the selected config or
  download directory, use private modes, reject symlinked targets, and use
  temp-file plus fsync/replace atomic writes.
- **Remote submissions:** `lh assignment submit` refuses without
  `--allow-real-submission` for a real upload. `--dry-run` resolves the
  destination without reading the file body or uploading. Non-TTY real
  writes also require `--yes`; interactive TTY confirmations display the
  destination on stderr and cancel on decline/EOF. Uploads are sent once and
  never replayed automatically.
- **Assessment creation:** `lh instructor quiz create` and
  `lh instructor assignment create` require
  `--allow-real-assessment-create` for a real write, plus `--yes` or an
  interactive confirmation. `--dry-run` validates and prints the projected
  payload without credentials or network. Unknown outcomes are reported as
  unknown and never replayed.
- **Draft feedback:** `lh instructor assignment feedback draft` saves only a
  draft comment, never publishes or grades, and never prints the comment
  body. It requires confirmation (or `--yes` non-interactively), validates the
  target before the prompt, revalidates after the prompt, and does not
  automatically replay uncertain writes.
- **Learner graded attempts:** `lh student attempt start`, `answer`, `next`,
  `previous`, and `submit` require `--allow-real-graded-attempt` for real
  graded write/preview actions; `--dry-run` stays offline. Read-only
  `page`, `verify`, `status`, `images`, and local-only `forget` are not gated
  by that flag. The CLI preserves sealed attempt cursors, distinguishes
  start/continue/uncertain states, handles enforced timers and expiry locally,
  and never automatically replays uncertain writes.
- **Secrets:** passwords, session cookies, TOTP/OTP codes, SAML responses, and
  decrypted credentials are never printed. Credentials and cookies are sealed
  through the credential store using `LH_SECRETS_PASSPHRASE` (PBKDF2-HMAC-
  SHA256) or the OS keyring. Cookies are restricted to the four D2L session
  names and sent only to the built-in HTTPS origin.

## State and defaults

The rewrite uses its own state and does not import old `lighthouse` state:

- Config root: `LH_CONFIG_DIR`, default `~/.config/lh` (mode 0700).
- Download root: `LH_CONFIG_DIR` config for tracked courses; default download
  root `~/Downloads/lh`, manifest `.lh-manifest.json`.
- Sealed artifacts in the config root: `session.json`, `credentials.json`,
  `mfa_pending.json`, optional `authenticator.json`, and per-quiz learner
  cursors `learner-<course>-<quiz>.json`.
- Config and locks: `course-config.json`, `renewal.lock`, `renewal.json`
  (unattended renewal breaker), and per-attempt locks
  `learner-<course>-<quiz>.lock`.
- Environment prefixes: native flags use `LH_*` (`LH_USERNAME`,
  `LH_PASSWORD`, `LH_SECRETS_PASSPHRASE`, `LH_CDP_PORT`, `LH_CONFIG_DIR`).
  Old `LIGHTHOUSE_*` variables are ignored for safety/opt-ins.
- Network origin is fixed to `https://lighthouse.manipal.edu`; there is no
  runtime base-URL or redirect bypass, and certificate verification fails
  closed on untrusted certificates.

## Tests

Diff parity suites compare the real Python reference CLI (tree at revision
`b0eccdf2ea84061781d15314956d44770803164d`) against the built native fixture
binary using synthetic local HTTPS fixtures only:

```bash
# get the pinned compiler and build the test binary
bash blood/tools/setup-toolchain.sh /path/to/toolchain
bash blood/build.sh /path/to/toolchain fixture

# install the Python CLI's pinned packages (Python 3.12)
python3 -m pip install --target /tmp/lh-ref-deps -r blood/tests/requirements-reference.txt
python3 -m pip install --target /tmp/lh-ref-ws-deps -r blood/tests/requirements-reference-ws.txt

# run every suite, six cases at a time
PYTHONPATH=/tmp/lh-ref-deps:/tmp/lh-ref-ws-deps:. \
  python3 blood/tests/run_all.py --native-bin /path/to/toolchain/lh-fixture --jobs 6

# run a focused differential suite or case filter
PYTHONPATH=/tmp/lh-ref-deps:/tmp/lh-ref-ws-deps:. \
  python3 blood/tests/cli_parity/run_cli_differential.py \
    --native-bin /path/to/toolchain/lh-fixture --filter CLI-01

PYTHONPATH=/tmp/lh-ref-deps:/tmp/lh-ref-ws-deps:. \
  python3 blood/tests/auth_parity/run_differential.py \
    --native-bin /path/to/toolchain/lh-fixture

PYTHONPATH=/tmp/lh-ref-deps:/tmp/lh-ref-ws-deps:. \
  python3 blood/tests/shared_parity/run_shared_differential.py \
    --native-bin /path/to/toolchain/lh-fixture

python3 blood/tests/check_coverage.py
```

The coverage map is `blood/coverage.md`; individual suites carry their own
`--filter`/`--row` selectors. Tests use isolated temporary homes, synthetic
accounts/keys, loopback servers, and no real LMS account or network access.
