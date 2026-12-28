# Contributing

| Path | Contents |
| --- | --- |
| `lh/` | The program. `*.blood` holds all decisions; `native.c` only binds libraries (HTTP, crypto, keyring, file modes, locks) |
| `tests/` | Tests in Blood. They run whole `lh` commands against scripted server replies |
| `docs/decisions.md` | How `lh` behaves and why |
| `scripts/` | Toolchain setup and build |

## Build and test

Install the libraries from the [README](README.md#install) first.

```sh
T=~/.cache/lh-toolchain
bash scripts/setup-toolchain.sh $T
bash scripts/build.sh $T          # builds $T/lh
bash scripts/build.sh $T test     # runs the tests
```

Tests use made-up data and never reach the network. CI runs the same commands
and scans the history for secrets.

## Pull requests

- Keep them small.
- Change behavior and its test together.
- Update the README and docs when a command or its JSON output changes.
- Never commit sign-in files, course data, LMS files, manifests or screenshots
  with student data.

Sign-in, session storage, downloads, submissions and error output need extra
care. See [REVIEW.md](REVIEW.md).
