#!/bin/bash
set -euo pipefail
root=$1 jail=$2 exchange=$3 input=$4 mode=$5 argument=$6 uid=$7 gid=$8 expected=$9
umask 022
mount -t tmpfs -o mode=755,nosuid,nodev,size=128m tmpfs "$jail"
mkdir -p "$jail"/{usr/bin,usr/lib,app/runtime,tmp,input,exchange}
chmod 1777 "$jail/tmp"
ro() {
  mount --bind "$1" "$2"
  mount -o "remount,bind,ro,nosuid,nodev${3:+,$3}" "$2"
}
ro /usr/bin "$jail/usr/bin"
ro /usr/lib "$jail/usr/lib"
ln -s usr/bin "$jail/bin"
ln -s usr/lib "$jail/lib"
if [[ -d /lib64 ]]; then mkdir "$jail/lib64"; ro /lib64 "$jail/lib64"; fi
ro "$root/runtime" "$jail/app/runtime" noexec
ro "$input" "$jail/input" noexec
mount --bind "$exchange" "$jail/exchange"
umask 077
cd /
exec /usr/sbin/chroot --userspec="$uid:$gid" --groups="$gid" "$jail" /usr/bin/setpriv --no-new-privs -- \
  /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/python3 -ISB /app/runtime/entry.py \
  "$mode" /input "$argument" /exchange "$expected"
