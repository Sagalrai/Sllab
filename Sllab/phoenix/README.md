# Phoenix: Detect. Investigate. Repair.
**`demo-app` is deliberately vulnerable. Run it locally only.**

## Run the full demo
Needs Docker, Python 3.11+. First-time downloads may take longer than the setup itself.

1. `cp .env.example .env`, then fill in the Gemini API key and both secrets.
2. Backend:

       docker build -t phoenix-sandbox docker/test-environment
       cd backend && python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
       set -a; . ../.env; set +a
       python main.py token     # paste into PHOENIX_AGENT_TOKEN in ../.env
       uvicorn main:app --host 0.0.0.0 --port 8000

   `--host 0.0.0.0` lets the demo container reach the API. Use a trusted network or firewall port 8000.
3. In a second terminal at the repo root: `docker compose up`

## Judge script
1. Open http://localhost:3001 and enter `PHOENIX_ADMIN_KEY`.
2. At http://localhost:3010, sign in with username `' OR 1=1 --` and any password. You are in as admin.
3. Watch Incidents, Vulnerabilities, then Repairs.
4. Click **Approve patch**, then repeat the attack: it now fails.

Reset between runs: `git checkout demo-app/lib/auth.mjs` (run `git init && git add . && git commit -m base` first).

## Demo store
Store: http://localhost:3010. Admin: http://localhost:3010/admin.
Fake accounts: `admin` and `alice`, password = `DEMO_PASSWORD` (set in `.env`).
Delete `demo-app/store.db` to reseed.

Flow: sign in to /admin, check "PHOENIX: connected", run **SQL injection test input**, open the PHOENIX
dashboard, compare original and patched code, approve, press **Re-run tests**, then run the scenario again.

Planted flaw: SQL injection in `lib/auth.mjs`. Customer login also has no rate limit (detected, not repaired).

## Limits
One rule set, one function-level repair, polling instead of websockets, a single shared admin key.
