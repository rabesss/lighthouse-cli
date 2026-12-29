---
name: contribution-toolchain
description: >-
  Build lh and run its tests before opening a PR. Use when a change is ready to
  validate or CI is red.
---

# Contribution toolchain

Follow [setup](../../../CONTRIBUTING.md#build-and-test) once. From the repo
root, use the wrapper so Blood sees a single package with the native bindings.
Run these sequentially; the wrapper replaces the stage each time.

```sh
T=${XDG_CACHE_HOME:-$HOME/.cache}/lh-toolchain
bash scripts/build.sh "$T" test --list attempt_tests.blood
bash scripts/build.sh "$T" test -k 'the final save'
```

Substitute the relevant bare filename or name substring. Before opening a PR:

```sh
bash scripts/build.sh "$T"
bash scripts/build.sh "$T" check
bash scripts/build.sh "$T" test --slowest 10
bash scripts/build.sh "$T" lint --dead
bash scripts/build.sh "$T" map --hotspots --smells
```

Review lint findings on changed code. Exit 1 with findings is advisory, not
permission to ignore compiler errors. See the [CI runbook](../../../docs/runbooks/ci-red-triage.md).
