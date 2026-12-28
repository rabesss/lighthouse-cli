# Lighthouse CLI

`lh` is a command-line tool for the D2L Brightspace LMS at
[lighthouse.manipal.edu](https://lighthouse.manipal.edu) (Manipal Academy of
Higher Education). It talks to the D2L REST API directly and signs in through
Microsoft SSO without a browser. It is made for AI agents and for students who
want their courses in the shell.

It is one native Linux x86-64 program, written in
[Blood](https://github.com/anomalyco/blood). It replaces the Python CLI
(`lighthouse`), which is kept at the tag
[`python-final`](https://github.com/rabesss/lighthouse-cli/tree/python-final).
Coming from that version? See [Moving from the Python CLI](#moving-from-the-python-cli).

## Install

```bash
git clone https://github.com/rabesss/lighthouse-cli
cd lighthouse-cli
bash scripts/install.sh
```

The script checks the system packages and prints the one command to install any
that are missing. Then it downloads the Blood compiler (pinned, SHA-256
checked), builds `lh` and puts it in `~/.local/bin`. It needs 6 GB of free disk
space. To update, run `git pull` and the script again.

It works on Arch and Ubuntu 24.04. Build on the system you run it on, because
library versions differ.

## Quick start

```bash
lh auth login                  # email, password, then a second factor
lh auth status

lh course list
lh content show "signals"
lh grade list
lh content download "signals" --dry-run
lh content sync "signals"      # only new and changed files

lh assignment list "signals"
lh assignment submit "signals" "Homework 1" --file homework.pdf --dry-run
```

A course is its numeric ID or part of its name. If the name matches more than
one course, `lh` lists them and exits 1. Run `lh COMMAND --help` for every
option.

`lh auth login` asks for your university email, password and a second factor. It
then offers to set up automatic sign-in, so you are not asked again when
Lighthouse signs you out, about every 5 days. See
[automatic sign-in](docs/auth-unattended.md).

Your sign-in is kept encrypted with a key from the system keyring. On a machine
without one, set `LH_SECRETS_PASSPHRASE`. For scripts and other second factors,
see [Microsoft sign-in](docs/auth-microsoft-sso.md).

## Output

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

## Safety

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
  decrypted credentials are never printed, except the one code the guided setup
  shows in the terminal. Credentials and cookies are sealed
  through the credential store using `LH_SECRETS_PASSPHRASE` (PBKDF2-HMAC-
  SHA256) or the OS keyring. Cookies are restricted to the four D2L session
  names and sent only to the built-in HTTPS origin.

## For AI agents

- Check `lh auth status --json` first.
- Put `--json` on the command itself, not on `lh` or a group. Check `ok` in
  the output and the exit code.
- Course and folder names work, but IDs from `lh course list --json` and
  `lh assignment list COURSE --json` are safer.
- Run a write with `--dry-run` first. Without a terminal, a write also needs
  `--yes`.
- An `unknown_outcome` error means the write may have happened. Look before
  trying again; `lh` never repeats a write.
- To take a quiz, follow [docs/agent-quizzes.md](docs/agent-quizzes.md).

## Files and settings

| Setting | Meaning | Default |
| --- | --- | --- |
| `LH_CONFIG_DIR` | Sign-in state and course configuration (mode 0700) | `~/.config/lh` |
| `LH_SECRETS_PASSPHRASE` | Encrypts the sign-in state when there is no OS keyring | |
| `LH_USERNAME`, `LH_PASSWORD` | Used by `lh auth login` | |
| `LH_MFA_METHOD` | `auto`, `sms`, `app`, `call`, `push` or `choose` | `auto` |
| `LH_CDP_PORT` | Browser port for `lh auth refresh` | `34165` |
| `LH_MAX_DOWNLOAD_BYTES` | Largest file to download | |

Downloads go to `~/Downloads/lh` unless you pass `--output-dir`. Each course
folder has a `.lh-manifest.json`, which `lh content sync` uses to skip files
that have not changed. Files removed from the course are reported as orphaned
and stay on disk.

The student role cannot read which semester a course belongs to. Run
`lh config course setup` to pick the courses to track and label them;
`download` and `sync` without a course use that list.

## Moving from the Python CLI

`lh` does not read the old CLI's state. Sign in again with `lh auth login`, and
set up tracked courses again with `lh config course setup`. Old
`LIGHTHOUSE_*` variables are ignored; the names above replace them. The old
state stays in `~/.config/lighthouse-cli` until you delete it.

JSON output now has one shape for every command (see [Output](#output)), and
real submissions, assessment creation and graded quiz changes each need their
own `--allow-real-...` option.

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

Deliberate differences are listed in [docs/decisions.md](docs/decisions.md).

## API endpoints

All paths are relative to `https://lighthouse.manipal.edu`.

| Feature | Method | Endpoint | Notes |
|---------|--------|----------|-------|
| API versions | GET | `/d2l/api/versions/` | Used for auth verification |
| Semesters | GET | `/d2l/le/manageCourses/api/mysemesters` | |
| Departments | GET | `/d2l/le/manageCourses/api/mydepartments` | |
| Roles | GET | `/d2l/le/manageCourses/api/myroles` | |
| Courses (enrollments) | GET | `/d2l/api/lp/1.47/enrollments/myenrollments/` | Full course list (paginated) |
| Content TOC | GET | `/d2l/api/le/1.93/{orgId}/content/toc` | Nested Modules/Topics |
| Topic details | GET | `/d2l/api/le/1.93/{orgId}/content/topics/{topicId}` | Returns topic details including HTML content |
| File download | GET | `/d2l/api/le/1.93/{orgId}/content/topics/{topicId}/file` | Binary response with `Content-Disposition` |
| Dropbox folders | GET | `/d2l/api/le/1.93/{orgId}/dropbox/folders/` | Paginated, returns assignment/dropbox info |
| Download attachment | GET | `/d2l/api/le/1.93/{orgId}/dropbox/folders/{folderId}/attachments/{fileId}` | Binary download |
| Submit file | POST | `/d2l/api/le/1.93/{orgId}/dropbox/folders/{folderId}/submissions/mysubmissions/` | Multipart/mixed body |
| Announcements | GET | `/d2l/api/le/1.93/{orgId}/news/` | |
| Grade schema | GET | `/d2l/api/le/1.93/{orgId}/grades/` | Grade objects with name, weight, max points |
| My grades | GET | `/d2l/api/le/1.93/{orgId}/grades/values/myGradeValues/` | Returns `GradeObjectIdentifier` (string) |
| Quizzes | GET | `/d2l/api/le/1.93/{orgId}/quizzes/` | Paginated: `{Objects: [...], Next: url\|null}` |
| Calendar | GET | `/d2l/api/le/1.93/{orgId}/calendar/events/` | |

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). Bundled data is listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
