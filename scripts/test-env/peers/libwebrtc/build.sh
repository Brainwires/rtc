#!/usr/bin/env bash
# Builds libwebrtc-peer offline against the pinned native libwebrtc prebuilt
# installed under /opt/libwebrtc in the test image (scripts/test-env/Dockerfile).
set -euo pipefail
OUT=$1
HERE=$(cd "$(dirname "$0")" && pwd)
g++ --version | head -1
g++ -std=c++17 -O2 -Wall -Wextra -DRTC_DESKTOP_DEVICE \
  -I/opt/libwebrtc/include \
  "$HERE/main.cpp" \
  -L/opt/libwebrtc/lib \
  -lwebrtc -lpthread \
  -Wl,-rpath,/opt/libwebrtc/lib \
  -o "$OUT/libwebrtc-peer"
