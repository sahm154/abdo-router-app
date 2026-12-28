#!/usr/bin/env bash
# Build APK without Gradle: aapt2 + javac + d8 + apksigner.
# Requires JDK 17 and Android SDK build-tools 34 + platform 34.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
TOOLS="${ANDROID_TOOLS:-$HOME/workspace/tools/android}"
JAVA_HOME="${JAVA_HOME:-$TOOLS/jdk}"
BT="$TOOLS/sdk/build-tools/34.0.0"
ANDROID_JAR="$TOOLS/sdk/platforms/android-34/android.jar"
OUT="$ROOT/build"
rm -rf "$OUT/gen" "$OUT/classes" "$OUT/dex"
mkdir -p "$OUT/gen" "$OUT/classes" "$OUT/dex"
export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"

"$BT/aapt2" compile --dir "$ROOT/app/src/main/res" -o "$OUT/res.zip"
"$BT/aapt2" link -o "$OUT/unsigned.apk" -I "$ANDROID_JAR" \
  --manifest "$ROOT/app/src/main/AndroidManifest.xml" \
  --java "$OUT/gen" --min-sdk-version 26 --target-sdk-version 34 \
  "$OUT/res.zip"
javac -encoding UTF-8 -source 17 -target 17 -cp "$ANDROID_JAR" -d "$OUT/classes" \
  "$ROOT/app/src/main/java/com/abdo/router40/ZyxelClient.java" \
  "$ROOT/app/src/main/java/com/abdo/router40/MainActivity.java" \
  "$ROOT/app/src/main/java/com/abdo/router40/UsageLedger.java" \
  "$ROOT/app/src/main/java/com/abdo/router40/UsageService.java" \
  $(find "$OUT/gen" -name '*.java')
"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output "$OUT/dex" \
  $(find "$OUT/classes" -name '*.class')
cd "$OUT/dex" && zip -q ../unsigned.apk classes.dex && cd "$ROOT"
"$BT/zipalign" -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
if [ ! -f "$OUT/debug.keystore" ]; then
  keytool -genkeypair -keystore "$OUT/debug.keystore" -storepass android \
    -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 \
    -validity 10000 -dname "CN=Abdo Router Debug" >/dev/null 2>&1
fi
"$BT/apksigner" sign --ks "$OUT/debug.keystore" --ks-pass pass:android \
  --key-pass pass:android --out "$ROOT/router-v4.0.apk" "$OUT/aligned.apk"
"$BT/apksigner" verify "$ROOT/router-v4.0.apk"
echo "APK: $ROOT/router-v4.0.apk"
