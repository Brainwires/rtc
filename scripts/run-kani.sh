#!/usr/bin/env bash
# Runs Kani bounded model-checking proof harnesses (`#[cfg(kani)]`) across the
# core wire-parser crates of `rtci`: rtci-srtp, rtci-sctp, rtci-stun, rtci-rtp.
#
# Prerequisites:
#   cargo install --locked kani-verifier
#   cargo kani setup
#
# Usage:
#   ./scripts/run-kani.sh              # verify all 4 crates
#   ./scripts/run-kani.sh rtci-srtp    # verify a single crate
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if ! command -v cargo-kani >/dev/null 2>&1; then
  echo "ERROR: cargo-kani is not installed." >&2
  echo "Install it with:" >&2
  echo "  cargo install --locked kani-verifier && cargo kani setup" >&2
  exit 1
fi

DEFAULT_CRATES=(
  rtci-srtp
  rtci-sctp
  rtci-stun
  rtci-rtp
)

if [ "$#" -gt 0 ]; then
  CRATES=("$@")
else
  CRATES=("${DEFAULT_CRATES[@]}")
fi

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"

for crate in "${CRATES[@]}"; do
  echo "==> Running Kani bounded model-checking proofs for ${crate}"
  cargo kani --package "${crate}" --lib --default-unwind 32
done

echo "==> All Kani proof harnesses PASSED for: ${CRATES[*]}"
