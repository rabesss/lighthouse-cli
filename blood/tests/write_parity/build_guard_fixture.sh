#!/bin/bash
# Rebuild the preserved historical enforced-timer guard fixture from commit 9eac242.
# Usage: bash blood/tests/write_parity/build_guard_fixture.sh <toolchain-root> [output-path] [source-repo-or-tree]
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 <toolchain-root> [output-path] [source-repo-or-tree]" >&2
    exit 2
fi

toolchain=$(cd "$1" && pwd)
out=${2:-"$toolchain/lh-fixture-guard-9eac242"}
source_arg=${3:-}
commit=9eac2422238fdcf463fff54af24edff01fdd53f3
expected_sha256=67543612d72957428cf241d7958bf0b17ade70b2987fcb7e3f33085a9547cbcd
script_dir=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$script_dir/../../.." && pwd)

for required in "$toolchain/blood" "$toolchain/deps"; do
    if [ ! -e "$required" ]; then
        echo "error: toolchain entry not found: $required" >&2
        exit 2
    fi
done

tmp=$(mktemp -d)
build_root=$(mktemp -d)
cleanup() {
    rm -rf "$tmp" "$build_root"
}
trap cleanup EXIT

if [ -n "$source_arg" ] && git -C "$source_arg" rev-parse --git-dir >/dev/null 2>&1; then
    source_repo=$(cd "$source_arg" && pwd)
    git -C "$source_repo" archive "$commit" blood | tar -x -C "$tmp"
elif [ -n "$source_arg" ] && [ -f "$source_arg/blood/build.sh" ]; then
    source_tree=$(cd "$source_arg" && pwd)
    cp -a "$source_tree/blood" "$tmp/blood"
else
    git -C "$repo" archive "$commit" blood | tar -x -C "$tmp"
fi
ln -s "$toolchain/blood" "$build_root/blood"
ln -s "$toolchain/deps" "$build_root/deps"

lock=${TMPDIR:-/tmp}/lh-blood-build-exclusive.lock
flock "$lock" bash "$tmp/blood/build.sh" "$build_root" fixture

actual_sha256=$(sha256sum "$build_root/lh-fixture" | awk '{print $1}')
if [ "$actual_sha256" != "$expected_sha256" ]; then
    echo "error: preserved guard fixture sha256 mismatch: expected $expected_sha256, got $actual_sha256" >&2
    exit 1
fi

mkdir -p "$(dirname "$out")"
install -m 0755 "$build_root/lh-fixture" "$out"
echo "built preserved guard fixture $out sha256 $actual_sha256"
