#!/bin/sh
# Stage to a private test root or install to an explicitly selected appliance.
# The caller supplies a trusted digest. Never enroll, enable or restart a service.
set -eu
fail() { echo "$1" >&2; exit 1; }
[ "$#" -ge 3 ] || fail "install|rollback openwrt|systemd ABSOLUTE_ROOT [archive sha256]"
action=$1 platform=$2 root=${3%/}
case "$3" in /*) ;; *) fail "absolute root required";; esac
case "$platform" in
  systemd) entry=systemd/meow-resident.service; unit=$root/etc/systemd/system/meow-resident.service; mode=644;;
  openwrt) entry=openwrt/meow-resident; unit=$root/etc/init.d/meow-resident; mode=755;;
  *) fail "unknown platform";;
esac
bin=$root/usr/bin/meow-resident
umask 022
mkdir -p "$(dirname "$bin")" "$(dirname "$unit")"
[ ! -L "$bin" ] && [ ! -L "$unit" ] || fail "symlink destination"
lock="$root/usr/bin/.meow-resident-install"
mkdir -m 700 "$lock" || fail "installation in progress"
stage=$(mktemp -d "$(dirname "$unit")/.resident.XXXXXX") || { rmdir "$lock"; exit 1; }
trap 'rm -rf "$lock" "$stage"' EXIT
case "$action" in
  install)
    [ "$#" = 5 ] || fail "archive and trusted SHA256 required"
    cp "$4" "$lock/release.tar.gz"
    hash=$(sha256sum "$lock/release.tar.gz" | awk '{print $1}')
    [ -n "$hash" ] && [ "$hash" = "$5" ] || fail "digest mismatch"
    tar -xzOf "$lock/release.tar.gz" usr/bin/meow-resident > "$lock/program"
    tar -xzOf "$lock/release.tar.gz" "$entry" > "$stage/unit"
    [ -s "$lock/program" ] && [ -s "$stage/unit" ] || fail "empty release"
    if [ -e "$bin" ] || [ -e "$unit" ]; then
      [ -f "$bin" ] && [ -f "$unit" ] || fail "incomplete existing installation"
      cp "$bin" "$lock/previous"
      cp "$unit" "$stage/previous"
      mv -f "$lock/previous" "$bin.previous"
      mv -f "$stage/previous" "$unit.previous"
    fi;;
  rollback)
    [ "$#" = 3 ] || fail "unexpected arguments"
    cp "$bin.previous" "$lock/program"
    cp "$unit.previous" "$stage/unit";;
  *) fail "unsupported action";;
esac
[ -s "$lock/program" ] && [ -s "$stage/unit" ] || fail "empty release"
chmod 755 "$lock/program"
chmod "$mode" "$stage/unit"
# Switch each file by rename on its own filesystem. Caller stops service first.
mv -f "$stage/unit" "$unit"
mv -f "$lock/program" "$bin"
