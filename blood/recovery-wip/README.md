# Unverified recovery WIP (allowance hold)

This directory is a recovery-only checkpoint added after the model allowance hold.
The shared application source and tests remain at functional commit `db54ad1`; this
commit changes no source, test, coverage, or decision file. Nothing in these patches
is built, verified, integrated, or credited to coverage. Treat all WIP as unverified.

Bases and patches:

- `navigation-att-04-05-06-13-14-from-48ce972.patch`
  - Matching base: `48ce97259c52aa0a8a1a8be521b13f8775e35046`.
  - Source WIP from `/tmp/lh-attempt-guard4/snapshot/blood`: learner parser/media
    work plus partial answer/next/previous write-model, form-builder, marker-parser,
    and command-argument WIP. Includes new `cases_attempt_parser.py` tests intact.
  - The parser/media cases passed privately earlier; the later navigation command
    additions were not completed or re-verified before the hold. No row is credited.
  - SHA-256: `d00fd489a89e1e6dd57a155329b18bfc3ad20fd8ebea1f227ecf9dc103cdf867`.
  - Bytes: 203683.
- `images-att-10-21-from-48ce972.patch`
  - Matching base: `48ce97259c52aa0a8a1a8be521b13f8775e35046`.
  - Source/test WIP from `/tmp/lh-net-work/blood` for ATT-10 and ATT-21:
    `attempt_images.blood`, `attempt.blood`, `cli.blood`, native bindings,
    runner registration, `cases_attempt_images.py`, and
    `cases_attempt_isolation.py` intact. The worker's uncommitted coverage.md and
    DECISIONS.md drafts were intentionally left out (no unverified coverage credit).
  - SHA-256: `12a31bffc8fecae62a750976f5e69f1926eed97ce2928af13bc13a5a7ef12e6f`.
  - Bytes: 108175.
- Submit/verify: `/tmp/lh-prv-work/blood` is identical to `db54ad1`; no patch.

Both patches were generated against base `48ce972`; the shared tip is `db54ad1` (which
added preview files and touched `cli.blood`/`run_write_differential.py`/docs). Apply
in a private worktree and reconcile overlapping additive changes (`attempt.blood`
help/dispatch/constants, `cli.blood` dispatch, runner imports) before any build or
comparison. Do not treat patch presence as verification or coverage credit.
