#!/bin/bash
set -euo pipefail
unset CDPATH
toolchain=$1
[[ $toolchain == /* ]] || toolchain=$PWD/$toolchain
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Exercise the real pinned digest and extraction without a second download.
cat > "$work/curl" <<'SH'
#!/bin/bash
set -eu
url=${!#}
while [ "$1" != -o ]; do shift; done
cp "$toolchain/${url##*/}" "$2"
SH
chmod +x "$work/curl"
export toolchain PATH="$work:$PATH"
name=$'with\nnewline\n'
target=$work/$name
mkdir -p "$work/shadow/$name"
setup=$PWD/scripts/setup-toolchain.sh
(
    cd "$work"
    CDPATH="$work/shadow" bash "$setup" "$name"
)
test -x "$target/blood"
test ! -e "$work/shadow/$name/blood"
rm "$target/blood"
printf '#!/bin/bash\nexit 99\n' > "$work/curl"
bash scripts/setup-toolchain.sh "$target"
test -x "$target/blood"
bash scripts/build.sh "$target" test --list attempt_tests.blood
for archive in "$target"/blood-*.tar.gz; do
    printf 'corrupt' > "$archive"
done
rc=0
bash scripts/setup-toolchain.sh "$target" 2> "$work/err" || rc=$?
test "$rc" -eq 99
grep -q 'SHA-256 mismatch' "$work/err"

cp scripts/report-lint.sh "$work/"
cat > "$work/build.sh" <<'SH'
printf '%s\n' "$response"
exit "$lint_status"
SH
export lint_status response
response='{"error":"cannot open compiler store"}'
for lint_status in 1 2; do
    if bash "$work/report-lint.sh" "$target" > "$work/out" 2> "$work/err"; then
        echo "Accepted a compiler failure (exit $lint_status)" >&2
        exit 1
    fi
    grep -q 'cannot open compiler store' "$work/err"
    grep -q "exit $lint_status" "$work/err"
    test ! -s "$work/out"
done

lint_status=1
for finding in '{}' '{"rule":null}' '{"rule":""}' '{"rule":3}' '{"rule":"bad\nrule"}'; do
    response=$(printf '{"warnings":1,"advice":0,"findings":[%s],"dead":{"dead_count":0}}' "$finding")
    if bash "$work/report-lint.sh" "$target" > "$work/out" 2> "$work/err"; then
        echo "Accepted an invalid finding: $finding" >&2
        exit 1
    fi
    test ! -s "$work/out"
done

response='{"warnings":1,"advice":0,"findings":[{"rule":"unused_local"}],"dead":{"dead_count":0}}'
bash "$work/report-lint.sh" "$target" > "$work/out"
grep -q 'unused_local' "$work/out"
lint_status=0
response='{"warnings":0,"advice":1,"findings":[{"rule":"manual_for_else"}],"dead":{"dead_count":0}}'
bash "$work/report-lint.sh" "$target" > "$work/out"
grep -q 'manual_for_else' "$work/out"
