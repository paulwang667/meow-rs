#!/bin/sh
# Only operate on temporary roots. No privileged service operations.
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
tool=$(dirname "$0")/install.sh
for platform in openwrt systemd; do
  dest="$root/$platform"
  mkdir -p "$dest/etc/meow-resident"
  printf '%s' keep > "$dest/etc/meow-resident/edge.json"
  for version in old new; do
    mkdir -p "$root/pkg/usr/bin" "$root/pkg/openwrt" "$root/pkg/systemd"
    printf '%s' "$version" > "$root/pkg/usr/bin/meow-resident"
    printf '%s' "$version" > "$root/pkg/openwrt/meow-resident"
    printf '%s' "$version" > "$root/pkg/systemd/meow-resident.service"
    tar -C "$root/pkg" -czf "$root/release.tar.gz" usr/bin/meow-resident openwrt/meow-resident systemd/meow-resident.service
    hash=$(sha256sum "$root/release.tar.gz" | awk '{print $1}')
    sh "$tool" install "$platform" "$dest" "$root/release.tar.gz" "$hash"
    test "$(cat "$dest/usr/bin/meow-resident")" = "$version"
    test "$(cat "$dest/etc/meow-resident/edge.json")" = keep
    test ! -e "$dest/etc/meow-resident/enabled"
  done
  if sh "$tool" install "$platform" "$dest" "$root/release.tar.gz" BAD; then exit 1; fi
  test "$(cat "$dest/usr/bin/meow-resident")" = new
  sh "$tool" rollback "$platform" "$dest"
  test "$(cat "$dest/usr/bin/meow-resident")" = old
  test "$(cat "$dest/etc/meow-resident/edge.json")" = keep
  echo "PASS $platform install, preserve, upgrade, checksum failure, rollback"
done
