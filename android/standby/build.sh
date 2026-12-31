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
previous=${M5_UPGRADE_FROM:-}
case "$previous" in
  "") ;;
  /*) ;;
  *) previous="$PWD/$previous";;
esac
tls=${M5_TLS_STEP:-keep}
lineage=${M5_SIGNING_LINEAGE:-}
case "$tls" in
  stage) test -n "$previous" && test -n "${M5_NEXT_CA:-}" || exit 1;;
  keep|retire) test -z "${M5_NEXT_CA:-}" || exit 1;;
  *) exit 1;;
esac
if [ "$tls" != keep ] || [ -n "$lineage" ]; then
  test -n "$previous"
  test -n "${M5_LAB_CA:-}${M5_BIND_CA:-}"
  test -f "${M5_DEBUG_KEY:?persistent test signing key required}"
fi
cd "$here"
mkdir "$work/classes" "$work/tests"
javac --release 11 -encoding UTF-8 -d "$work/tests" src/org/mewedge/standby/Readiness.java tests/ReadinessTest.java
java -ea -cp "$work/tests" org.mewedge.standby.ReadinessTest
manifest=AndroidManifest.xml
apk=$out/MewEdge-standby-test.apk
set -- src/org/mewedge/standby/*.java
if [ -n "${M5_TRIAL_GATEWAY:-}" ]; then
  test -n "${M5_LAB_CA:-}" && test -z "${M5_BIND_CA:-}${previous}${M5_NEXT_CA:-}" || exit 1
  python3 -c 'import ipaddress,sys
ip=ipaddress.IPv4Address(sys.argv[1])
if not any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):
    sys.exit("private trial gateway required")' "$M5_TRIAL_GATEWAY"
fi
if [ -n "${M5_LAB_CA:-}${M5_BIND_CA:-}" ]; then
  manifest=lab/AndroidManifest.xml
  apk=$out/MewEdge-foreground-lab.apk
  mkdir -p "$work/lib/arm64-v8a" "$work/assets"
  cp "${CARGO_TARGET_DIR:-$here/../../target}/aarch64-linux-android/release/libmeow_android_host.so" "$work/lib/arm64-v8a/"
  if [ -n "${M5_BIND_CA:-}" ]; then
    [ -z "${M5_LAB_CA:-}" ] || { echo "select one build" >&2; exit 1; }
    manifest=lab/BindingManifest.xml
    apk=$out/MewEdge-binding-test.apk
    base=${M5_BIND_ORIGIN:?dedicated HTTPS origin required}
    case "$base" in https://*) ;; *) exit 1;; esac
    printf '%s' "${base%/}" > "$work/assets/origin"
  elif [ -n "${M5_TRIAL_GATEWAY:-}" ]; then
    manifest=lab/TrialManifest.xml
    apk=$out/MewEdge-trial-test.apk
    printf '%s' 'https://127.0.0.1:19467' > "$work/assets/origin"
    printf '%s' "$M5_TRIAL_GATEWAY" > "$work/assets/wifi_gateway"
  else
    printf '%s' 'https://10.0.2.2:18445' > "$work/assets/origin"
  fi
  openssl x509 -in "${M5_BIND_CA:-$M5_LAB_CA}" -out "$work/assets/controller.pem"
  if [ "$tls" = stage ]; then
    openssl x509 -in "$M5_NEXT_CA" >> "$work/assets/controller.pem"
  fi
  javac --release 11 -d "$work/tests" lab/Session.java tests/SessionTest.java
  java -ea -cp "$work/tests" org.mewedge.standby.SessionTest
  set -- lab/*.java
fi
javac --release 11 -encoding UTF-8 -classpath "$platform" -d "$work/classes" "$@"
"$tools/d8" --min-api 29 --lib "$platform" --output "$work" "$work"/classes/org/mewedge/standby/*.class
set --
if [ -n "${M5_VERSION_CODE:-}" ]; then
  test -n "$previous"
  set -- --replace-version --version-code "$M5_VERSION_CODE"
fi
"$tools/aapt2" link -I "$platform" --manifest "$manifest" "$@" -o "$work/raw.apk"
(cd "$work" && zip -q raw.apk classes.dex)
if [ -n "${M5_LAB_CA:-}${M5_BIND_CA:-}" ]; then
  (cd "$work" && zip -q raw.apk lib/arm64-v8a/*.so assets/*)
fi
"$tools/zipalign" -f 4 "$work/raw.apk" "$work/aligned.apk"
key=${M5_DEBUG_KEY:-$work/debug.p12}
if [ ! -e "$key" ]; then
  (umask 077; keytool -genkeypair -alias rehearsal -keystore "$key" -storepass android -keypass android \
    -keyalg RSA -keysize 2048 -validity 30 -dname 'CN=MewEdge Local Test')
fi
set --
if [ -n "$lineage" ]; then
  set -- --lineage "$lineage" --rotation-min-sdk-version 33 --v1-signing-enabled false --v2-signing-enabled false
fi
"$tools/apksigner" sign "$@" --ks "$key" --ks-pass pass:android --out "$work/signed.apk" "$work/aligned.apk"
"$tools/apksigner" verify "$work/signed.apk"
if [ -n "$previous" ]; then
  set -- --tls "$tls"
  if [ -n "$lineage" ]; then set -- "$@" --rotate-signer; fi
  python3 -B "$here/verify_upgrade.py" "$previous" "$work/signed.apk" "$@"
fi
"$tools/aapt2" dump permissions "$work/signed.apk"
mv "$work/signed.apk" "$apk"
if [ -f "$work/signed.apk.idsig" ]; then
  mv "$work/signed.apk.idsig" "$apk.idsig"
fi

# A separate, opt-in instrumentation APK. No diagnostic components in the app.
if [ "${M5_VAULT_TEST:-0}" = 1 ]; then
  test -n "${M5_LAB_CA:-}"
  mkdir "$work/probe" "$work/dex"
  javac --release 11 -encoding UTF-8 -classpath "$platform:$work/classes" -d "$work/probe" tests/VaultTest.java
  "$tools/d8" --min-api 34 --lib "$platform" --classpath "$work/classes" --output "$work/dex" "$work/probe/org/mewedge/standby/VaultTest.class"
  "$tools/aapt2" link -I "$platform" --manifest tests/VaultManifest.xml -o "$work/dex/probe.apk"
  (cd "$work/dex" && zip -q probe.apk classes.dex)
  "$tools/zipalign" -f 4 "$work/dex/probe.apk" "$work/probe.apk"
  "$tools/apksigner" sign --ks "$key" --ks-pass pass:android --out "$out/MewEdge-vault-test.apk" "$work/probe.apk"
  "$tools/apksigner" verify "$out/MewEdge-vault-test.apk"
fi
