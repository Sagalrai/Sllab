# Phoenix

Phoenix is a local security platform. The dashboard, API, scanner, monitoring receiver, repair proposal flow, and SQLite state live here. The intentionally vulnerable sample app is separate, in `../Phoenix-Test-Website/`.

Phoenix assesses explicitly registered **local source directories**. It does not probe arbitrary remote hosts. A separately hosted app can send authenticated monitoring events to the local Phoenix API using the Phoenix agent token.

## Local setup

Requirements: Python 3.11+, Node.js 20 (the sample target has a native SQLite dependency), Docker Engine (isolated verification), and a Gemini API key to generate repair proposals.

1. Configure the local secrets:

       if [ ! -f .env ]; then cp .env.example .env; fi

   This only creates `.env` when it does not exist; it will not overwrite an existing key or other local settings. Phoenix uses Gemini exclusively for repair suggestions (`GEMINI_API_KEY` and optional `GEMINI_MODEL`). OpenAI is not a repair provider. If updating an older `.env`, keep its existing values and add or edit only the Phoenix settings you need. An OpenAI API key cannot be renamed into a Gemini key; use a Gemini API key for `GEMINI_API_KEY`. Generate missing `PHOENIX_JWT_SECRET` and `PHOENIX_ADMIN_KEY` values with `openssl rand -hex 32`. Phoenix reads secrets on the backend only; it never sends them to the dashboard.
2. Install backend and dashboard dependencies:

       python3 -m venv backend/.venv
       backend/.venv/bin/pip install -r backend/requirements.txt
       cd dashboard && npm ci && cd ..
3. Start Phoenix:

       ./start.sh

   The script starts the backend and dashboard on loopback. Stop both with Ctrl-C.

Dashboard: <http://localhost:3001>

To add your logo, place it at `dashboard/public/phoenix-logo.png`. Until then, the dashboard shows the Phoenix wordmark.

Backend health: <http://localhost:8000/health>

Backend API docs: <http://localhost:8000/docs>

The SQLite database remains at `backend/phoenix.db`; isolated repair backups are stored separately under `backend/.phoenix-backups/`. Both are ignored by Git.

## Register and scan a local project

Open the dashboard, enter `PHOENIX_ADMIN_KEY`, then choose **Projects → Add project**. Enter a project name and an existing local directory path. Targets must be under `PHOENIX_TARGET_ROOT` (by default, the directory containing `Phoenix-Test-Website`), and contain `lib/` and `package.json`. Phoenix rejects paths inside or above its own product directory.

Choose **Scan now** to check the local source files. Phoenix keeps the issue and each repair step in its local database. Gemini is off for new projects until you turn it on; when enabled, the matching function and issue details may be sent to Gemini. The sample project stays enabled to preserve the existing workflow. Phoenix waits up to 30 seconds for each Gemini request and makes up to three attempts for temporary network or server errors. It uses exponential backoff and follows the service's retry instructions. It does not retry authentication, model, or other permanent request errors.

Phoenix checks a suggested fix before testing it in a temporary Docker container with internet access turned off. A fix that passes still waits for your approval. After approval, Phoenix checks that the original file has not changed, saves a backup, applies the change, then tests it again. If those final checks fail, Phoenix restores the backup. The current repair checks are intentionally narrow and only allow the existing SQL-injection repair shape in `lib/auth.mjs`.

The **Testing** page keeps previous attempts and shows whether scanning, Gemini, fix checks, Docker tests, the security rescan, approval, or applying the fix failed. Technical details are expandable. When a temporary Gemini failure can be retried, you can ask Phoenix to try again; it updates the same issue instead of creating another one.

`PHOENIX_TARGET` selects the default sample project; `PHOENIX_TARGET_ROOT` controls which local directories can be registered. Relative paths in `.env` resolve from `backend/`.

## Connect application monitoring

The event receiver accepts signed agent events at `POST /events`; the JWT project claim selects a registered project. The token for the sample project is generated locally:

       cd backend
       python main.py token

For another registered project, pass its project ID: `python main.py token <project-id>`. Tokens expire after seven days. Configure the target app's server environment with `PHOENIX_URL=http://localhost:8000` and `PHOENIX_AGENT_TOKEN=<generated-token>`. The agent reports login metadata only; it does not transmit passwords.

The separate sample site can be started independently:

       cd ../Phoenix-Test-Website
       cp .env.example .env.local
       npm ci
       npm run dev

Set `PHOENIX_AGENT_TOKEN` in its `.env.local` if you want its monitoring adapter connected. The sample site is deliberately vulnerable; run it locally only. Its frontend, backend, database, and styles are not part of the Phoenix dashboard or Phoenix server.

## Configuration and safeguards

- Backend: `http://localhost:8000`; dashboard: `http://localhost:3001`.
- The API and dashboard bind to loopback by default. Keep them local; do not expose the admin key.
- The dashboard keeps the admin key in memory only. API health reports whether Gemini is configured, never the key.
- Docker is used only by the isolated verification runner. The Phoenix backend itself runs on the host and does not receive a Docker socket through Compose.
- Without Docker, scans and findings still work, but isolated verification will report an explicit failure.
- `docker-compose.yml` is intentionally not used to start the backend: keeping verification on the host avoids granting the dashboard/backend container access to the host Docker socket. `./start.sh` starts the complete local product.
