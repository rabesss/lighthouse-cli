# Contributing

## Layout

| Path | Contents |
| --- | --- |
| `lh/` | The program. `*.blood` holds all decisions; `native.c` only binds libraries (HTTP, crypto, keyring, file modes, locks) |
| `tests/` | Comparison suites: each case runs the last Python CLI and `lh` against the same local servers |
| `tests/repo/` | Checks on the repository itself |
| `docs/coverage.md` | Every tracked behavior and the cases that cover it |
| `docs/decisions.md` | Design decisions and deliberate differences from the Python CLI |
| `scripts/` | Toolchain, build, reference setup and the secret check |

## Build and test

Install the libraries from the [README](README.md#install) first. The
comparison needs Python 3.12 and user namespaces.

```sh
T=~/.cache/lh-toolchain
bash scripts/setup-toolchain.sh $T
bash scripts/build.sh $T            # $T/lh
bash scripts/build.sh $T fixture    # $T/lh-fixture, for the tests

# unit tests
(cd $T/project-lh && env -i HOME=$T PATH=/usr/bin:/bin BLOOD_DAEMON=0 ../blood test)

# comparison: unpack the last Python CLI and its pinned packages, then run
bash scripts/setup-reference.sh
python3 tests/run_all.py --native-bin $T/lh-fixture --jobs 6
python3 tests/run_all.py --native-bin $T/lh-fixture --filter DL-01
```

`fixture` builds accept local test servers; the normal build has no such
option. Tests use made-up accounts and local servers only. No test may need a
real account.

Repository checks:

```sh
pip install -r requirements-dev.txt
pre-commit install
ruff check .
python scripts/check_secrets.py
python tests/check_coverage.py
pytest -q
```

CI (`.github/workflows/ci.yml`) runs all of the above on every non-draft PR.

## Pull requests

- Keep them small.
- Change behavior and its test case together. If the change makes `lh` differ
  from the Python CLI on purpose, mark the case and add the reason to
  `docs/decisions.md`.
- Update the README and docs when a command or its JSON output changes.
- Never commit sign-in files, course data, LMS files, manifests or screenshots
  with student data.

Sign-in, session storage, downloads, submissions and error output need extra
care. See [REVIEW.md](REVIEW.md).
