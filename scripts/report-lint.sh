#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
report=$(mktemp)
trap 'rm -f "$report"' EXIT

# Blood also writes compiler failures to stdout in JSON mode. Only a
# complete lint report makes exit 1 advisory.
status=0
bash "$here/build.sh" "$1" lint --dead --json > "$report" || status=$?
if (( status > 1 )) || ! jq -ers '
    select(length == 1) | .[0] |
    select((.warnings | type) == "number" and (.advice | type) == "number"
        and (.dead.dead_count | type) == "number" and (.findings | type) == "array") |
    "### Blood lint (advisory)",
    "\(.warnings) warnings, \(.advice) suggestions, \(.dead.dead_count) potentially unused definitions.",
    "",
    (.findings | group_by(.rule)[] | "- `\(.[0].rule)`: \(length)")
' "$report"; then
    echo "Blood lint failed or returned an invalid report (exit $status):" >&2
    # Quote arbitrary compiler output so it cannot emit workflow commands.
    head -c 4096 "$report" | jq -Rs . >&2
    exit 1
fi
