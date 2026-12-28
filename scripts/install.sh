#!/bin/bash
# Usage: bash scripts/install.sh
# Checks the libraries, gets the pinned Blood compiler, builds lh and installs
# it in ~/.local/bin. Run it again to update after a git pull.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=${XDG_CACHE_HOME:-$HOME/.cache}/lh-toolchain
bin=$HOME/.local/bin

[ "$(uname -sm)" = "Linux x86_64" ] || { echo "lh runs on 64-bit Linux (x86-64) only." >&2; exit 1; }

missing=
command -v clang >/dev/null || missing=1
for file in /usr/include/{libsoup-3.0/libsoup/soup.h,libsecret-1/libsecret/secret.h,libxml2/libxml/parser.h,openssl/ssl.h}; do
    [ -e "$file" ] || missing=1
done
gio=gio/modules/libgiognutls.so
[ -e "/usr/lib/$gio" ] || [ -e "/usr/lib/x86_64-linux-gnu/$gio" ] || missing=1
if [ -n "$missing" ]; then
    echo "lh needs a few system packages first. Run this, then run the installer again:" >&2
    if command -v pacman >/dev/null; then
        echo "  sudo pacman -S --needed clang glib-networking libsoup3 libsecret libxml2 openssl" >&2
    else
        echo "  sudo apt install clang lld libc6-dev libsoup-3.0-dev libsecret-1-dev libxml2-dev libssl-dev glib-networking" >&2
    fi
    exit 1
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
run() {
    echo "$1"
    shift
    "$@" >"$log" 2>&1 || { cat "$log" >&2; echo "The installation stopped. Nothing was installed." >&2; exit 1; }
}
version=$(sed -n 's/^version=//p' "$here/setup-toolchain.sh")
if [ "$(cat "$root/lh-blood-version" 2>/dev/null)" != "$version" ]; then
    run "Getting the Blood compiler..." bash "$here/setup-toolchain.sh" "$root"
    echo "$version" >"$root/lh-blood-version"
fi
run "Building lh (about a minute)..." bash "$here/build.sh" "$root"
install -Dm755 "$root/lh" "$bin/lh"
echo "Installed $("$bin/lh" --version) in $bin."
case ":$PATH:" in
    *":$bin:"*) echo "Next: lh auth login" ;;
    *) echo "$bin is not in your PATH yet. Next: $bin/lh auth login" ;;
esac
