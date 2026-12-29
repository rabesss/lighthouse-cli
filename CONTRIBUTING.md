# Contributing

| Path | Contents |
| --- | --- |
| `lh/` | The program. `*.blood` holds all decisions; `native.c` only binds libraries (HTTP, crypto, keyring, file modes, locks) |
| `tests/` | Tests in Blood. They run whole `lh` commands against scripted server replies |
| `docs/decisions.md` | How `lh` behaves and why |
| `scripts/` | Toolchain setup and build |

## Build and test

`bash scripts/install.sh` names any missing system package. It also prepares
the toolchain. To build without installing `lh` into your PATH:

```sh
T=${XDG_CACHE_HOME:-$HOME/.cache}/lh-toolchain
bash scripts/setup-toolchain.sh "$T"
bash scripts/build.sh "$T"                    # builds $T/lh
bash scripts/build.sh "$T" check              # checks even uncalled definitions
bash scripts/build.sh "$T" test --slowest 10  # full suite with timings
```

Setup verifies the pinned archive's SHA-256 before extraction, even on a
cache hit. CI caches only that archive, not the extracted toolchain or project.

The wrapper stages `lh/`, native libraries and, for check, test and lint,
`tests/` in one Blood package. Use **bare filenames**, not `tests/...`.
Each invocation replaces `$T/project-lh`; run commands sharing a toolchain
one at a time and edit only the original sources.

```sh
bash scripts/build.sh "$T" test --list attempt_tests.blood
bash scripts/build.sh "$T" test attempt_tests.blood
bash scripts/build.sh "$T" test -k 'the final save'
```

Use `tests/*_tests.blood` for command tests or inline `test` blocks for
unit tests. Tests use made-up data and never reach the network.

### Diagnostics

```sh
bash scripts/build.sh "$T" lint
bash scripts/build.sh "$T" lint --dead
bash scripts/build.sh "$T" map --hotspots --smells
```

Blood 0.0.23 exits 0 for clean or advice-only lint reports and 1 for
warnings. `--dead` includes regular lint findings and also exits 1 for
unused definitions. CI treats these findings as advisory only when it gets
a valid report. Compiler failures and invalid reports fail the job.
Run `bash tests/ci.sh "$T"` after setup to check archive handling and lint
reporting (requires `jq`). The map covers production
sources only and reports callers, cyclomatic complexity and potential smells.
CI requires a successful build, whole-package check, tests and valid reports.
It also scans the Git history for secrets.

## Pull requests

- Keep them small.
- Change behavior and its test together.
- Update the README and docs when a command or its JSON output changes.
- Never commit sign-in files, course data, LMS files, manifests or screenshots
  with student data.

Sign-in, session storage, downloads, submissions and error output need extra
care. See [REVIEW.md](REVIEW.md).
