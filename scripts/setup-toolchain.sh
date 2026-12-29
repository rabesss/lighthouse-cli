#!/bin/bash
# Usage: bash scripts/setup-toolchain.sh <toolchain-root>
# Downloads the pinned Blood release, checks it and prepares <toolchain-root>
# for scripts/build.sh, using the libraries installed on this machine.
set -euo pipefail
version=0.0.23
sha256=22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a # pragma: allowlist secret
url=https://github.com/anomalyco/blood/releases/download/v$version/blood-$version-linux-x86_64.tar.gz

[ $# = 1 ] || { echo "usage: $0 <toolchain-root>" >&2; exit 2; }
mkdir -p -- "$1"
root=$1
[[ $root == /* ]] || root=$PWD/$root
work=$(mktemp -d "$root/.setup.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
archive=$root/${url##*/}
verify() {
    local digest
    digest=$(sha256sum < "$1") || return 1
    if [ "${digest%% *}" != "$sha256" ]; then
        echo "error: Blood archive SHA-256 mismatch" >&2
        return 1
    fi
}
if [ ! -f "$archive" ] || ! verify "$archive"; then
    curl -fsSL --retry 3 -o "$work/blood.tar.gz" "$url"
    verify "$work/blood.tar.gz"
    mv "$work/blood.tar.gz" "$archive"
fi
mkdir "$work/x"
tar xzf "$archive" -C "$work/x"
if ! IFS= read -r -d '' binary < <(find "$work/x" -maxdepth 3 -type f -name blood -perm -u+x -print0 -quit); then
    echo "error: no blood executable in the release" >&2
    exit 1
fi
cp -a "${binary%/*}"/. "$root"/
mkdir -p "$root/deps"
ln -sfn /usr "$root/deps/usr"
echo "Blood $version is ready in $root"
