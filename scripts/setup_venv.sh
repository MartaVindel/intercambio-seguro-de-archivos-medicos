#!/bin/sh
set -e
# Simple setup script to create a virtualenv and install requirements
# Usage: sh scripts/setup_venv.sh

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

if [ -d ".venv" ]; then
  echo ".venv already exists — skipping creation. To recreate, remove .venv first."
else
  python3 -m venv .venv
  echo "Created virtual environment at $ROOT_DIR/.venv"
fi

echo "Installing required packages..."
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

echo "Done. Activate the venv with: . .venv/bin/activate"
