#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if [ ! -f .env ]; then
  printf 'Missing phoenix/.env. Copy .env.example to .env and configure the required keys.\n' >&2
  exit 1
fi

PYTHON_BIN="${PYTHON:-python3}"
if [ -x backend/.venv/bin/python ]; then
  PYTHON_BIN="$ROOT/backend/.venv/bin/python"
fi
if ! "$PYTHON_BIN" -c 'import fastapi, jwt, uvicorn' >/dev/null 2>&1; then
  printf 'Phoenix backend dependencies are missing. Install backend/requirements.txt first.\n' >&2
  exit 1
fi
if [ ! -d dashboard/node_modules ]; then
  printf 'Dashboard dependencies are missing. Run npm ci in phoenix/dashboard first.\n' >&2
  exit 1
fi
(
  cd backend
  exec "$PYTHON_BIN" -m uvicorn main:app --host 127.0.0.1 --port 8000
) &
backend_pid=$!

(
  cd dashboard
  export HOST=127.0.0.1
  export NEXT_PUBLIC_API_URL=http://localhost:8000
  export NEXT_TELEMETRY_DISABLED=1
  exec env -u GEMINI_API_KEY -u PHOENIX_JWT_SECRET -u PHOENIX_ADMIN_KEY -u PHOENIX_AGENT_TOKEN npm run dev
) &
dashboard_pid=$!

cleanup() {
  kill "$dashboard_pid" "$backend_pid" 2>/dev/null || true
  wait "$dashboard_pid" 2>/dev/null || true
  wait "$backend_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

printf 'Phoenix dashboard: http://localhost:3001\n'
printf 'Phoenix API:       http://localhost:8000\n'
printf 'Press Ctrl-C to stop both local services.\n'
wait -n "$backend_pid" "$dashboard_pid"
