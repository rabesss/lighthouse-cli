#!/bin/bash
set -eu
usage() {
    echo "usage: $0 <toolchain-root> [production|check|test|lint|map] [Blood arguments...]" >&2
    exit 2
}
[ -n "${1:-}" ] || usage
unset CDPATH
src=$(cd "$(dirname "$0")/.." && pwd)
root=$1
[[ $root == /* ]] || root=$PWD/$root
cd -P -- "$root"
root=$PWD
mode=${2:-production}
case "$mode" in
    production)
        [ "$#" -le 2 ] || usage
        set -- build --dev -o "$root/lh"
        ;;
    check|test|lint|map) shift ;;
    *) usage ;;
esac
test "$(df --output=avail -B1 . | tail -1)" -ge 6442450944
usr=$root/deps/usr
lib=$usr/lib/x86_64-linux-gnu
test -d "$lib/glib-2.0" || lib=$usr/lib
mkdir -p gio
ln -sfn "$lib/gio/modules/libgiognutls.so" gio/libgiognutls.so
stage=$root/project-lh
rm -rf "$stage"
mkdir -p "$stage/include" "$stage/lib"
cp "$src"/lh/*.blood "$src"/lh/native.c "$stage"/
case "$mode" in
    check|test|lint) cp "$src"/tests/*.blood "$stage"/ ;;
esac

xml=$usr/include/libxml2
test -d "$xml" || xml=/usr/include/libxml2
# Blood's loader requires package-relative regular files, not SDK symlinks.
cp -RL "$usr"/include/{libsecret-1,libsoup-3.0,glib-2.0} "$xml" "$stage"/include/
cp "$lib/glib-2.0/include/glibconfig.h" "$stage"/include/
cp -L "$lib"/lib{secret-1,soup-3.0}.so "$stage"/lib/
for name in gio-2.0 glib-2.0 gobject-2.0; do
    so=$lib/lib$name.so.0
    test -e "$so" || so=/usr/lib/x86_64-linux-gnu/lib$name.so.0
    cp -L "$so" "$stage/lib/lib$name.so"
done

cd "$stage"
exec env -i HOME="$root" PATH=/usr/bin:/bin BLOOD_CACHE_MAX_GB=1 \
    BLOOD_DAEMON=0 BLOOD_JOBS=1 BLOOD_THREADS=1 BLOOD_WORKERS=1 \
    taskset -c 0 "$root/blood" "$@"
