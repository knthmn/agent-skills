#!/bin/bash
set -euo pipefail
DEST=${1:?usage: fetch_assets.sh <assets-dir>}
mkdir -p "$DEST/fonts" "$DEST/vendor"
FS=https://cdn.jsdelivr.net/fontsource/fonts
get() {
  [ -s "$2" ] && return 0
  curl -fsSL --retry 3 -o "$2.tmp" "$1" && mv "$2.tmp" "$2"
}
for w in 400 500 600 700; do
  for ext in ttf woff2; do
    get "$FS/instrument-sans@5.3.0/latin-$w-normal.$ext" "$DEST/fonts/instrument-sans-latin-$w-normal.$ext"
  done
done
for ext in ttf woff2; do
  get "$FS/instrument-sans@5.3.0/latin-400-italic.$ext" "$DEST/fonts/instrument-sans-latin-400-italic.$ext"
  for w in 400 600; do
    get "$FS/jetbrains-mono@5.3.0/latin-$w-normal.$ext" "$DEST/fonts/jetbrains-mono-latin-$w-normal.$ext"
  done
done
get https://cdn.jsdelivr.net/npm/htm@3.1.1/preact/standalone.umd.js "$DEST/vendor/htm-preact-standalone.umd.js"
echo "assets in $DEST"
