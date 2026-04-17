#!/usr/bin/env bash
set -euo pipefail
###############################################################################
# setup.sh — Install project dependencies and build the Rust binary
###############################################################################

# ── Install Python Web Dependencies ──────────────────────────────────────────
echo "Setting up Python environment and installing dependencies..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
fi
# Activate the virtual environment
source venv/bin/activate
pip install --upgrade pip
pip install fastapi uvicorn python-multipart

# ── Decompress block fixtures if not already present ─────────────────────────
if compgen -G "fixtures/blocks/*.dat.gz" > /dev/null 2>&1; then
  for gz in fixtures/blocks/*.dat.gz; do
    dat="${gz%.gz}"
    if [[ ! -f "$dat" ]]; then
      echo "Decompressing $(basename "$gz")..."
      gzip -dc "$gz" > "$dat"
    fi
  done
fi

# ── Build the Rust binary ─────────────────────────────────────────────────────
echo "Building chainlens (release)..."
cargo build --release

echo "Setup complete"