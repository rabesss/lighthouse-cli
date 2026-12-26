#!/bin/bash
# Input: private directory with the verified release and Ubuntu packages extracted into deps/.
set -eu
src=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$1" && pwd)
cd "$root"
test "$(df --output=avail -B1 . | tail -1)" -ge 6442450944
usr=$root/deps/usr
lib=$usr/lib/x86_64-linux-gnu
mkdir project gio
ln -s "$lib/gio/modules/libgiognutls.so" gio/
cp "$src"/{main.blood,package.blood,native.c} project/

# Blood's loader requires package-relative regular files, not SDK symlinks.
mkdir project/include project/lib
cp -RL "$usr"/include/{libsecret-1,libsoup-3.0,glib-2.0} /usr/include/libxml2 project/include/
cp "$lib/glib-2.0/include/glibconfig.h" project/include/
cp -L "$lib"/lib{secret-1,soup-3.0}.so project/lib/
for name in gio-2.0 glib-2.0 gobject-2.0; do
    cp -L "/usr/lib/x86_64-linux-gnu/lib$name.so.0" "project/lib/lib$name.so"
done

cd project
exec env -i HOME="$root" PATH=/usr/bin:/bin BLOOD_CACHE_MAX_GB=1 \
    BLOOD_DAEMON=0 BLOOD_JOBS=1 BLOOD_THREADS=1 BLOOD_WORKERS=1 \
    taskset -c 0 "$root/blood" build --dev -o "$root/proof"
