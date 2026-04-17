#!/usr/bin/env bash
set -euo pipefail
###############################################################################
# cli.sh — Bitcoin transaction / block analyzer CLI
#
# Usage:
#   ./cli.sh <fixture.json>                              Single-transaction mode
#   ./cli.sh --block <blk.dat> <rev.dat> <xor.dat>      Block mode
###############################################################################

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINARY="$SCRIPT_DIR/target/release/chainlens"

# ── Sanity-check: binary must exist ─────────────────────────────────────────
if [[ ! -x "$BINARY" ]]; then
  printf '{"ok":false,"error":{"code":"SETUP_ERROR","message":"Binary not found — run setup.sh first"}}\n'
  echo "Error: $BINARY not found. Run setup.sh first." >&2
  exit 1
fi

# ── Argument validation ──────────────────────────────────────────────────────
if [[ $# -eq 0 ]]; then
  printf '{"ok":false,"error":{"code":"INVALID_ARGS","message":"Usage: cli.sh <fixture.json> or cli.sh --block <blk> <rev> <xor>"}}\n'
  exit 1
fi

# ── Block mode ───────────────────────────────────────────────────────────────
if [[ "${1:-}" == "--block" ]]; then
  shift
  if [[ $# -lt 3 ]]; then
    printf '{"ok":false,"error":{"code":"INVALID_ARGS","message":"Block mode requires: --block <blk.dat> <rev.dat> <xor.dat>"}}\n'
    exit 1
  fi

  BLK_FILE="$1"
  REV_FILE="$2"
  XOR_FILE="$3"

  for f in "$BLK_FILE" "$REV_FILE" "$XOR_FILE"; do
    if [[ ! -f "$f" ]]; then
      printf '{"ok":false,"error":{"code":"FILE_NOT_FOUND","message":"File not found: %s"}}\n' "$f"
      exit 1
    fi
  done

  mkdir -p out
  exec "$BINARY" --block "$BLK_FILE" "$REV_FILE" "$XOR_FILE"
fi

# ── Single-transaction mode ───────────────────────────────────────────────────
FIXTURE="$1"

if [[ ! -f "$FIXTURE" ]]; then
  printf '{"ok":false,"error":{"code":"FILE_NOT_FOUND","message":"Fixture file not found: %s"}}\n' "$FIXTURE"
  exit 1
fi

mkdir -p out
exec "$BINARY" "$FIXTURE"