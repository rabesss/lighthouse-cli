#!/bin/bash
# Usage: bash scripts/setup-toolchain.sh <toolchain-root>
# Downloads the pinned Blood release, checks it and prepares <toolchain-root>
# for scripts/build.sh, using the libraries installed on this machine.
set -euo pipefail
version=0.0.23
sha256=22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a # pragma: allowlist secret
url=https://github.com/anomalyco/blood/releases/download/v$version/blood-$version-linux-x86_64.tar.gz

[ $# = 1 ] || { echo "usage: $0 <toolchain-root>" >&2; exit 2; }
mkdir -p "$1"
root=$(cd "$1" && pwd)
work=$(mktemp -d "$root/.setup.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
archive=$root/${url##*/}
verify() {
    printf '%s  %s\n' "$sha256" "$1" | sha256sum -c --quiet
}
if [ ! -f "$archive" ] || ! verify "$archive"; then
    curl -fsSL --retry 3 -o "$work/blood.tar.gz" "$url"
    verify "$work/blood.tar.gz"
    mv "$work/blood.tar.gz" "$archive"
fi
mkdir "$work/x"
tar xzf "$archive" -C "$work/x"
binary=$(find "$work/x" -maxdepth 3 -type f -name blood -perm -u+x | head -1)
[ -n "$binary" ] || { echo "error: no blood executable in the release" >&2; exit 1; }
cp -a "$(dirname "$binary")"/. "$root"/
mkdir -p "$root/deps"
ln -sfn /usr "$root/deps/usr"
echo "Blood $version is ready in $root"
