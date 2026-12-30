#!/usr/bin/env bash
# Apple Silicon, with an installed iOS simulator runtime. Never use the default device set.
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077
lab=$(mktemp -d /private/tmp/meow-ios.XXXXXXXX)
sim() { xcrun simctl --set "$lab/devices" "$@"; }
cleanup() {
  if [[ -n ${udid:-} ]]; then
    sim shutdown "$udid" || true
    sim delete "$udid" || return
  fi
  rm -rf -- "$lab"
}
trap cleanup EXIT
mkdir "$lab/devices" "$lab/GeoLab.app"
cp scripts/geo-clients-ios/Info.plist "$lab/GeoLab.app/"
xcrun --sdk iphonesimulator swiftc -parse-as-library -sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)" \
  -target arm64-apple-ios16.0-simulator -module-cache-path "$lab/modules" \
  scripts/geo-clients-ios/Lab.swift -o "$lab/GeoLab.app/Lab"
udid=$(sim create GeoPortalLab "${IOS_DEVICE_TYPE:-com.apple.CoreSimulator.SimDeviceType.iPhone-17e}")
sim bootstatus "$udid" -b
sim install "$udid" "$lab/GeoLab.app"
GEO_IOS_LAB="$lab" GEO_IOS_UDID="$udid" node scripts/check-geo-clients.cjs
