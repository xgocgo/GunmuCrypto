#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=build/jvm
rm -rf "$OUT"
mkdir -p "$OUT/classes"
javac -encoding UTF-8 -source 8 -target 8 -Xlint:none \
  -classpath app/libs/apksigner.jar -d "$OUT/classes" \
  $(find engine/src/main/java -name '*.java') \
  tools/jvm/TestCrypto.java tools/jvm/BuildTestApk.java tools/jvm/EncryptApkCli.java
java -cp "$OUT/classes:app/libs/apksigner.jar" TestCrypto
