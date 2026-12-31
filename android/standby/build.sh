#!/bin/sh
# Self-contained SDK build. No app store credentials, device installation or Gradle resolution.
set -eu
here=$(CDPATH='' cd "$(dirname "$0")" && pwd)
out=${1:?output directory required}
mkdir -p "$out"
out=$(cd "$out" && pwd)
sdk=${ANDROID_HOME:?set ANDROID_HOME}
tools=$sdk/build-tools/36.0.0
platform=$sdk/platforms/android-36/android.jar
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$here"
mkdir "$work/classes" "$work/tests"
javac --release 11 -encoding UTF-8 -d "$work/tests" src/org/mewedge/standby/Readiness.java tests/ReadinessTest.java
java -ea -cp "$work/tests" org.mewedge.standby.ReadinessTest
javac --release 11 -encoding UTF-8 -classpath "$platform" -d "$work/classes" src/org/mewedge/standby/*.java
"$tools/d8" --min-api 29 --lib "$platform" --output "$work" "$work"/classes/org/mewedge/standby/*.class
"$tools/aapt2" link -I "$platform" --manifest AndroidManifest.xml -o "$work/raw.apk"
(cd "$work" && zip -q raw.apk classes.dex)
"$tools/zipalign" -f 4 "$work/raw.apk" "$work/aligned.apk"
key=${M5_DEBUG_KEY:-$work/debug.p12}
if [ ! -e "$key" ]; then
  (umask 077; keytool -genkeypair -alias rehearsal -keystore "$key" -storepass android -keypass android \
    -keyalg RSA -keysize 2048 -validity 30 -dname 'CN=MewEdge Local Test')
fi
apk=$out/MewEdge-standby-test.apk
"$tools/apksigner" sign --ks "$key" --ks-pass pass:android --out "$apk" "$work/aligned.apk"
"$tools/apksigner" verify "$apk"
"$tools/aapt2" dump permissions "$apk"
