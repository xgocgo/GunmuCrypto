#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

ANDROID_HOME="${ANDROID_HOME:-/opt/tools/android-sdk}"
AJ="$ANDROID_HOME/platforms/android-34/android.jar"
BUILD_TOOLS="$ANDROID_HOME/build-tools/34.0.0"
OUT=build/loader
rm -rf "$OUT"
mkdir -p "$OUT/classes" "$OUT/dex" app/src/main/assets

javac -encoding UTF-8 -source 8 -target 8 -Xlint:none -classpath "$AJ" -d "$OUT/classes" \
  engine/src/main/java/com/gunmu/crypto/engine/CryptoException.java \
  engine/src/main/java/com/gunmu/crypto/engine/CryptoUtil.java \
  engine/src/main/java/com/gunmu/crypto/engine/Hkdf.java \
  engine/src/main/java/com/gunmu/crypto/engine/Sha3.java \
  engine/src/main/java/com/gunmu/crypto/engine/ChaCha20Poly1305.java \
  engine/src/main/java/com/gunmu/crypto/engine/X25519.java \
  engine/src/main/java/com/gunmu/crypto/engine/MLKEM.java \
  engine/src/main/java/com/gunmu/crypto/engine/CryptoEngine.java \
  engine/src/main/java/com/gunmu/crypto/engine/Encrypted.java \
  engine/src/main/java/com/gunmu/crypto/engine/DexContainer.java \
  loader/src/main/java/com/gunmu/crypto/loader/LoaderApp.java \
  loader/src/main/java/com/gunmu/crypto/loader/EnvGuard.java

"$BUILD_TOOLS/d8" --lib "$AJ" --min-api 21 --output "$OUT/dex" \
  $(find "$OUT/classes" -name '*.class')

cp "$OUT/dex/classes.dex" app/src/main/assets/loader.dex
echo "loader.dex: $(stat -c%s app/src/main/assets/loader.dex) bytes"
