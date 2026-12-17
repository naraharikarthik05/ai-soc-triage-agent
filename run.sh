#!/usr/bin/env bash
set -e

echo "🛡  AI SOC Triage Agent — Quick Start"
echo "======================================"

# Create venv if not present
if [ ! -d ".venv" ]; then
  echo "→ Creating virtual environment..."
  python3 -m venv .venv
fi

source .venv/bin/activate

echo "→ Installing dependencies..."
pip install -q -r requirements.txt

# Copy .env.example → .env if no .env exists
if [ ! -f ".env" ]; then
  cp .env.example .env
  echo "→ Created .env from .env.example (no API keys needed for demo)"
fi

echo ""
echo "→ Starting server at http://localhost:8000"
echo "   Press Ctrl+C to stop"
echo ""

uvicorn main:app --host 0.0.0.0 --port 8000 --reload
