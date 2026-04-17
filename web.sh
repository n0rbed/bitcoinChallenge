#!/usr/bin/env bash
set -euo pipefail

PORT="${PORT:-3000}"

# Activate the virtual environment if it exists
if [ -d "venv" ]; then
    source venv/bin/activate
else
    echo "️ Warning: 'venv' not found. Did you run setup.sh?"
fi

# Launch the FastAPI app
# Using exec ensures the uvicorn process replaces the bash script process
exec uvicorn server:app --host 0.0.0.0 --port "$PORT"