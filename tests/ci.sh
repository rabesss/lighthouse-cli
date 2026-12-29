#!/bin/bash
set -euo pipefail
unset CDPATH
[ "$#" -eq 1 ] && [ -n "$1" ] || { echo "usage: $0 <toolchain-root>" >&2; exit 2; }
toolchain=$1
[[ $toolchain == /* ]] || toolchain=$PWD/$toolchain
work=$(mktemp -d)
[[ $work == /* ]] || work=$PWD/$work
trap 'rm -rf "$work"' EXIT
export TMPDIR=$work
cd "$(dirname "$0")/.."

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
mkdir -p "$work/shadow/$name" "$work/shadow/scripts"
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
CDPATH="$work/shadow" bash scripts/build.sh "$target" test --list attempt_tests.blood
for archive in "$target"/blood-*.tar.gz; do
    printf 'corrupt' > "$archive"
done
rc=0
bash scripts/setup-toolchain.sh "$target" 2> "$work/err" || rc=$?
test "$rc" -eq 99
grep -q 'SHA-256 mismatch' "$work/err"

mkdir "$work/scripts"
cp scripts/report-lint.sh "$work/scripts/"
cd "$work"
export CDPATH="$work/shadow"
cat > scripts/build.sh <<'SH'
printf '%s\n' "$response"
exit "$lint_status"
SH
export lint_status response
reject() {
    response=$1
    if bash scripts/report-lint.sh "$target" > out 2> err; then
        echo "Accepted invalid lint output (exit $lint_status): $response" >&2
        exit 1
    fi
    grep -q "exit $lint_status" err
    test ! -s out
}
for lint_status in 1 2; do
    reject '{"error":"cannot open compiler store"}'
    grep -q 'cannot open compiler store' err
done

lint_status=1
for finding in '{}' '{"rule":null}' '{"rule":""}' '{"rule":3}' '{"rule":"bad\nrule"}'; do
    reject '{"warnings":1,"advice":0,"findings":['"$finding"'],"dead":{"dead_count":0}}'
done
reject '{"warnings":-1,"advice":2,"findings":[{"rule":"unused_local"}],"dead":{"dead_count":0}}'
reject '{"warnings":0.5,"advice":0.5,"findings":[{"rule":"unused_local"}],"dead":{"dead_count":0}}'
reject '{"warnings":0,"advice":0,"findings":[],"dead":{"dead_count":1e-999}}'
reject '{"warnings":2,"advice":0,"findings":[{"rule":"unused_local"}],"dead":{"dead_count":0}}'

response='{"warnings":1,"advice":0,"findings":[{"rule":"unused_local"}],"dead":{"dead_count":0}}'
bash scripts/report-lint.sh "$target" > out
grep -q 'unused_local' out
lint_status=0
response='{"warnings":0,"advice":1,"findings":[{"rule":"manual_for_else"}],"dead":{"dead_count":0}}'
bash scripts/report-lint.sh "$target" > out
grep -q 'manual_for_else' out
