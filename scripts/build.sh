#!/bin/bash
# Usage: bash scripts/build.sh <toolchain-root> [production|test]
# Builds <toolchain-root>/lh, or runs the Blood test suite in test mode.
set -eu
src=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$1" && pwd)
mode=${2:-production}
case "$mode" in
    production|test) ;;
    *) echo "usage: $0 <toolchain-root> [production|test]" >&2; exit 2 ;;
esac
cd "$root"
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
cp "$src"/lh/package.blood "$stage"/
if [ "$mode" = test ]; then
    cp "$src"/tests/*.blood "$stage"/
fi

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
if [ "$mode" = test ]; then
    exec env -i HOME="$root" PATH=/usr/bin:/bin BLOOD_CACHE_MAX_GB=1 \
        BLOOD_DAEMON=0 BLOOD_JOBS=1 BLOOD_THREADS=1 BLOOD_WORKERS=1 \
        taskset -c 0 "$root/blood" test
fi
exec env -i HOME="$root" PATH=/usr/bin:/bin BLOOD_CACHE_MAX_GB=1 \
    BLOOD_DAEMON=0 BLOOD_JOBS=1 BLOOD_THREADS=1 BLOOD_WORKERS=1 \
    taskset -c 0 "$root/blood" build --dev -o "$root/lh"
