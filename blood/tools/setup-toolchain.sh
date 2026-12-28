#!/bin/bash
# Usage: bash blood/tools/setup-toolchain.sh <toolchain-root>
# Downloads the pinned Blood release, checks it and prepares <toolchain-root>
# for blood/build.sh, using the libraries installed on this machine.
set -euo pipefail
version=0.0.23
sha256=22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a # pragma: allowlist secret
url=https://github.com/anomalyco/blood/releases/download/v$version/blood-$version-linux-x86_64.tar.gz

[ $# = 1 ] || { echo "usage: $0 <toolchain-root>" >&2; exit 2; }
mkdir -p "$1"
root=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/blood.tar.gz" "$url"
echo "$sha256  $work/blood.tar.gz" | sha256sum -c --quiet
mkdir "$work/x"
tar xzf "$work/blood.tar.gz" -C "$work/x"
binary=$(find "$work/x" -maxdepth 3 -type f -name blood -perm -u+x | head -1)
[ -n "$binary" ] || { echo "error: no blood executable in the release" >&2; exit 1; }
cp -a "$(dirname "$binary")"/. "$root"/
mkdir -p "$root/deps"
ln -sfn /usr "$root/deps/usr"
echo "Blood $version is ready in $root"
