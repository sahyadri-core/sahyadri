#!/bin/bash
# Sahyadri Archival Node — Full IBD, retain all history
set -euo pipefail

echo "---------------------------------------------------"
echo " Starting Sahyadri Archival Node (Full IBD)"
echo "---------------------------------------------------"
echo " gRPC: :27113"
echo " Borsh RPC: :27110"
echo " JSON RPC: :27112"
echo " P2P: :26111"
echo " Mode: Archival — full chain history retained"
echo "---------------------------------------------------"

APPDIR="${SAHYADRI_APPDIR:-$HOME/.sahyadri}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
NODE_BIN="$SCRIPT_DIR/target/release/sahyadrid"

# DHARA Proof-of-Folding & Epoch Terminal proving (enabled by default on archival node)
export SAHYADRI_DHARA_POF="${SAHYADRI_DHARA_POF:-1}"
export SAHYADRI_DHARA_EPOCH="${SAHYADRI_DHARA_EPOCH:-1}"
echo " DHARA PoF: $SAHYADRI_DHARA_POF | DHARA Epoch: $SAHYADRI_DHARA_EPOCH"

EXTRA_FLAGS=()
if [ "${SAHYADRI_UNSYNCED_MINING:-0}" = "1" ]; then
 EXTRA_FLAGS+=(--enable-unsynced-mining)
 echo " Unsynced mining: ON (local testing only)"
fi

source "$(dirname "$0")/rpc-setup.sh" "$@"

exec "$NODE_BIN" \
 --appdir "$APPDIR" \
 --archival \
 --unsaferpc \
 "${EXTRA_FLAGS[@]}" \
 "${RPC_FLAGS[@]}" \
 --enable-saras-tx \
 --nodnsseed \
 --disable-upnp \
 --rpclisten-borsh=127.0.0.1:27110 \
 --rpclisten-json=127.0.0.1:27112 \
 --rpclisten=127.0.0.1:27113
