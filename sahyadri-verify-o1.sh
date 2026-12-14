#!/usr/bin/env bash
# Check an O(1) chain proof archive against a verifier pin.
#   ./sahyadri-verify-o1.sh <archive-file> [block-hash-hex]
# The pin comes from SAHYADRI_O1_VERIFIER_PIN_FILE, or the default path below.
set -euo pipefail

ARCHIVE="${1:-}"
BLOCK="${2:-}"
PIN="${SAHYADRI_O1_VERIFIER_PIN_FILE:-$HOME/Downloads/sahyadri_o1_v32.verifier-pin}"

if [ -z "$ARCHIVE" ]; then
  echo "usage: $0 <archive-file> [block-hash-hex]" >&2
  exit 2
fi
[ -s "$PIN" ] || { echo "verifier pin missing or empty: $PIN" >&2; exit 2; }

cd "$(dirname "$0")"
echo "pin: $PIN  sha256=$(sha256sum "$PIN" | cut -d' ' -f1)"
echo "check that this hash is the one you provisioned before trusting the result"

if [ -n "$BLOCK" ]; then
  exec cargo run --release -q -p sahyadri-plonky3 --bin verify_o1_archive -- "$ARCHIVE" "$PIN" "$BLOCK"
else
  exec cargo run --release -q -p sahyadri-plonky3 --bin verify_o1_archive -- "$ARCHIVE" "$PIN"
fi
