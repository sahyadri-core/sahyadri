#!/bin/bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
NODE_BIN="$SCRIPT_DIR/target/release/sahyadrid"

EXTRA_FLAGS=()
if [ "${SAHYADRI_UNSYNCED_MINING:-0}" = "1" ]; then
  EXTRA_FLAGS+=(--enable-unsynced-mining)
fi

exec "$NODE_BIN" \
  --testnet \
  --disable-upnp \
  "${EXTRA_FLAGS[@]}" \
  --enable-saras-tx \
  --rpclisten-borsh=127.0.0.1:27110 \
  --rpclisten-json=127.0.0.1:27112 \
  --rpclisten=127.0.0.1:27113
