# Rewrite in Blood

`lh` replaced the Python CLI on 2026-12-28. It is one native Linux x86-64
program, so a server or agent needs no Python environment and no browser.

The old command tree grew one flag at a time; `lh` groups commands by what they
act on and gives every command the same JSON envelope. Real submissions,
assessment creation and graded quiz changes are off unless an option asks for
them.

The cost: Blood is young and pinned to one version, and only Linux x86-64 is
supported. The Python CLI (tag `python-final`) stays the reference: every tracked
behavior is compared against it in CI.

ADRs 0001 to 0004 were written for the Python CLI. Their decisions still hold,
except that sign-in no longer uses a browser at all, and the manifest is now
`.lh-manifest.json`. Details are in [decisions.md](../decisions.md).

Status: accepted
