#!/bin/sh
set -eu
cd "$(dirname "$0")"
out=${1:?use a private, absolute output directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tools=$ANDROID_HOME/build-tools/36.0.0
sdk=$ANDROID_HOME/platforms/android-36/android.jar
mkdir -p "$work/classes" "$work/lib/arm64-v8a"
cp "${CARGO_TARGET_DIR:-../../target}/aarch64-linux-android/release/libmeow_collab_android.so" "$work/lib/arm64-v8a/"
case "${COLLAB_INSPECT:-0}" in 0) inspect=false;;1) inspect=true;;*) exit 1;;esac
echo "package org.mewedge.collab.trial; final class Trial { static final boolean INSPECT=$inspect; }" > "$work/Trial.java"
manifest=AndroidManifest.xml
set -- Main.java
if [ "$inspect" = true ]; then
    manifest="$work/AndroidManifest.xml"
    sed '/<application /a\
  <provider android:name=".Samples" android:authorities="org.mewedge.collab.trial.documents" android:exported="true" android:grantUriPermissions="true" android:permission="android.permission.MANAGE_DOCUMENTS"><intent-filter><action android:name="android.content.action.DOCUMENTS_PROVIDER"/></intent-filter></provider>
' AndroidManifest.xml > "$manifest"
    set -- "$@" tests/Samples.java
fi
javac --release 11 -encoding UTF-8 -classpath "$sdk" -d "$work/classes" "$@" "$work/Trial.java"
"$tools/d8" --min-api 33 --lib "$sdk" --output "$work" "$work"/classes/org/mewedge/collab/trial/*.class
"$tools/aapt2" compile --dir res -o "$work/res.zip"
"$tools/aapt2" link -I "$sdk" --manifest "$manifest" -o "$work/raw.apk" "$work/res.zip"
(cd "$work" && zip -q raw.apk classes.dex lib/arm64-v8a/*.so)
"$tools/zipalign" -f 4 "$work/raw.apk" "$work/aligned.apk"
key="$out/isolated.p12"
if [ ! -e "$key" ]; then
 (umask 077; keytool -genkeypair -alias collab -keystore "$key" -storepass android -keypass android -keyalg RSA -keysize 2048 -validity 7 -dname 'CN=MewEdge Collaboration Trial')
fi
"$tools/apksigner" sign --ks "$key" --ks-pass pass:android --out "$out/Collab.apk" "$work/aligned.apk"
"$tools/apksigner" verify "$out/Collab.apk"
"$tools/aapt2" dump permissions "$out/Collab.apk"
