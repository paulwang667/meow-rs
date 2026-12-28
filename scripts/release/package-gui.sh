#!/usr/bin/env bash
# Package the pure-Rust desktop control panel (meow-edge-gui) into a macOS
# .app/.dmg bundle. Without MEOW_RELEASE_SIGNING_KEY the output is explicitly
# marked UNSIGNED CANARY and must NOT be published as an official release.
#
# The GUI calls `resolve_edge_binary()` which looks for a sibling `meow`
# binary, so --kernel is mandatory: a GUI-only .dmg cannot start the service.
#
# Usage:
#   scripts/release/package-gui.sh --binary target/release/meow-edge-gui \
#     --kernel target/release/meow --out-dir /tmp/meow-gui-dist \
#     [--version 0.30.0]
set -euo pipefail

BINARY=""
KERNEL=""
OUT_DIR=""
VERSION=""

while (($# > 0)); do
  case "$1" in
    --binary) BINARY="$2"; shift 2 ;;
    --kernel) KERNEL="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$BINARY" && -f "$BINARY" ]] || { echo "--binary <path> is required" >&2; exit 2; }
[[ -n "$KERNEL" && -f "$KERNEL" ]] || { echo "--kernel <path> is required" >&2; exit 2; }
[[ -n "$OUT_DIR" ]] || { echo "--out-dir <dir> is required" >&2; exit 2; }
[[ "$(uname -s)" == "Darwin" ]] || { echo "macOS .app/.dmg packaging requires Darwin" >&2; exit 2; }
command -v hdiutil >/dev/null || { echo "hdiutil is required" >&2; exit 1; }
command -v iconutil >/dev/null || { echo "iconutil is required" >&2; exit 1; }

if [[ -z "$VERSION" ]]; then
  VERSION="$(grep -m1 '^version = ' Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')"
fi
# Keep in sync with crates/meow-edge-gui/src/brand.rs:NAME.
APP_NAME="MewEdge"
ARCH="$(uname -m)"
case "$ARCH" in
  arm64) PLATFORM="macos-arm64" ;;
  x86_64) PLATFORM="macos-x86_64" ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 2 ;;
esac
SUFFIX=""
if [[ -z "${MEOW_RELEASE_SIGNING_KEY:-}" ]]; then
  SUFFIX="-canary"
fi
DMG_NAME="${APP_NAME}-${VERSION}-${PLATFORM}${SUFFIX}.dmg"

mkdir -p "$OUT_DIR"
APP="$OUT_DIR/${APP_NAME}.app"
rm -rf "$APP" "$OUT_DIR/$DMG_NAME"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
install -m 0755 "$BINARY" "$APP/Contents/MacOS/meow-edge-gui"
install -m 0755 "$KERNEL" "$APP/Contents/MacOS/meow"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>${APP_NAME}</string>
  <key>CFBundleDisplayName</key><string>${APP_NAME}</string>
  <key>CFBundleIdentifier</key><string>cn.ai4opc.meow-edge-gui</string>
  <key>CFBundleExecutable</key><string>meow-edge-gui</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundleIconFile</key><string>AppIcon.icns</string>
  <key>CFBundleIconName</key><string>AppIcon</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

# Generate a standard macOS .icns from the same brand mark the GUI draws, so
# Finder, Dock and Launchpad show the app icon instead of a generic placeholder.
# This must happen before codesign so the resource is sealed into the bundle.
ICONSET="$OUT_DIR/.app.iconset"
rm -rf "$ICONSET"
"$BINARY" --export-iconset "$ICONSET"
iconutil -c icns -o "$APP/Contents/Resources/AppIcon.icns" "$ICONSET"
rm -rf "$ICONSET"

# Always sign the bundle itself: rustc emits a linker-signed adhoc Mach-O whose
# CodeDirectory has "Info.plist=not bound, Sealed Resources=none". Dropping that
# binary into an unsigned .app makes macOS Gatekeeper reject it as corrupted
# ("code has no resources but signature indicates they must be present").
# An ad-hoc signature fixes bundle integrity; it is NOT a Developer ID
# signature, so Gatekeeper still requires an explicit user override on download.
if [[ -n "${MEOW_APPLE_IDENTITY:-}" ]]; then
  codesign --force --deep --timestamp=none --identifier cn.ai4opc.meow-edge-gui \
    --sign "$MEOW_APPLE_IDENTITY" "$APP"
  echo "SIGNED: Apple Developer ID ($MEOW_APPLE_IDENTITY)"
else
  codesign --force --deep --identifier cn.ai4opc.meow-edge-gui --sign - "$APP"
  echo "AD-HOC SIGNED: bundle integrity only; no Apple Developer ID, Gatekeeper override required"
fi
codesign --verify --deep --strict "$APP"

# Standard macOS DMG layout: the app beside an /Applications alias so Finder
# presents the familiar "drag to Applications" install affordance, plus a short
# README for the Gatekeeper override required by an ad-hoc signed canary build.
STAGE="$OUT_DIR/.dmg-stage"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/${APP_NAME}.app"
cp "$APP/Contents/Resources/AppIcon.icns" "$STAGE/.VolumeIcon.icns"
ln -s /Applications "$STAGE/Applications"
cat > "$STAGE/README.txt" <<EOF
${APP_NAME} ${VERSION} — macOS ${ARCH} canary build

Install: drag ${APP_NAME}.app onto the Applications folder alias.
If macOS says "cannot be opened because the developer cannot be verified":
  Right-click ${APP_NAME}.app -> Open -> Open, or run:
  xattr -dr com.apple.quarantine "/Applications/${APP_NAME}.app"

Service platform: https://cp.ai4opc.com.cn
This is an ad-hoc signed canary build, not a notarized official release.
EOF
# Create a writable image first so FinderInfo (custom volume icon) can be
# enabled on the volume, then convert to the compressed UDZO we ship.
DMG_RW="$OUT_DIR/.${DMG_NAME%.dmg}.udrw.dmg"
hdiutil create -volname "$APP_NAME" -srcfolder "$STAGE" -ov -format UDRW "$DMG_RW" >/dev/null
rm -rf "$STAGE"
if command -v SetFile >/dev/null; then
  MOUNT="$(mktemp -d "${TMPDIR:-/tmp}/meow-edge-dmg.XXXXXX")"
  if hdiutil attach -nobrowse -noautoopen -mountpoint "$MOUNT" "$DMG_RW" >/dev/null 2>&1; then
    SetFile -a C "$MOUNT" || echo "WARN: could not enable custom volume icon" >&2
    hdiutil detach -quiet "$MOUNT" >/dev/null 2>&1 || true
  else
    echo "WARN: could not mount dmg to enable custom volume icon" >&2
  fi
  rmdir "$MOUNT" 2>/dev/null || true
fi
hdiutil convert "$DMG_RW" -format UDZO -o "$OUT_DIR/$DMG_NAME" >/dev/null
rm -f "$DMG_RW"
shasum -a 256 "$OUT_DIR/$DMG_NAME" > "$OUT_DIR/$DMG_NAME.sha256"

if [[ -n "${MEOW_RELEASE_SIGNING_KEY:-}" ]]; then
  echo "SIGNING KEY PRESENT: run sign-release.sh to produce release-manifest.json/.sig"
else
  echo "UNSIGNED CANARY PACKAGE — do NOT publish as an official release"
fi
echo "OUTPUT: $OUT_DIR/$DMG_NAME"
cat "$OUT_DIR/$DMG_NAME.sha256"
