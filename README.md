# Sentinel

Sentinel is a cybersecurity monitoring prototype that combines file and URL analysis with incident history and a real-time dashboard. It is intended for learning and demonstration, not as a replacement for antivirus, endpoint detection, or a production security operations platform.

## What it does

- **File scanning:** static analysis including SHA-256, entropy, file signature and extension checks, suspicious-string extraction, YARA rules, PE inspection, and optional VirusTotal hash reputation. Uploaded files are analyzed, not executed.
- **URL scanning:** combines Google Safe Browsing, brand-typosquatting heuristics, WHOIS domain age, URL lexical features, DNS signals, and an optional ML prediction. These are signals and heuristics, not proof that a URL is safe or malicious.
- **Incident reports:** high- and critical-risk file/URL findings can receive a plain-language report from Groq's OpenAI-compatible API using a Llama model. A configured `GROQ_API_KEY` is required for generated reports.
- **File watcher:** a separate watcher can send newly created files from a watched folder to the backend's `/scan/file` endpoint.
- **Incident dashboard:** React loads incident history from the API, supports server-side status filtering, search, and CSV export, and listens for live `new_alert` and `incident_updated` messages over Socket.IO. Each incident has a lifecycle (open → acknowledged → resolved, or false positive), an optional assignee, structured evidence, and an append-only investigation note log.
- **Identity and storage:** registration/login endpoints issue JWTs, and every scan, incident, and monitoring route requires one. PostgreSQL stores users and incidents; incidents are owner-scoped, with host-level agent events shared across authenticated users. Repeat detections are deduplicated per owner inside a configurable window. Redis is used for short-lived incident-list caching and best-effort live alert delivery. MongoDB is included in the local Compose stack for threat-intelligence development.

## Current scope and limitations

This is an actively evolving prototype. The web application starts the API and Redis-to-Socket.IO bridge; it does not automatically start every standalone process or network monitoring loop. Those monitor modules are experimental and should not be presented as continuously active without separately verifying their launch and data flow. The dashboard's connection indicator describes the Socket.IO connection, not proof that every monitor is healthy.

URL risk weights are heuristic and need evaluation against a labeled dataset. The URL ML component is optional and should not be described as a validated production model. External reputation and AI features depend on provider keys, network access, and provider availability. Redis Pub/Sub is best-effort and does not replay messages missed by disconnected clients; PostgreSQL remains the incident history source of truth, and the API keeps working when Redis is offline. Schema upgrades use idempotent startup migrations rather than Alembic, so there is no revision history or downgrade path. Authentication is enforced on API routes and Socket.IO connections, but the deployment is still intended for local use: there is no TLS, no rate limiting, and the default secrets must be rotated before any wider exposure.

## Architecture

```mermaid
flowchart LR
   W[File watcher] -->|POST /scan/file| API[FastAPI]
   UI[React dashboard] -->|Scan and history requests| API
   API --> FS[File analysis]
   API --> US[URL analysis]
   FS --> VT[VirusTotal, optional]
   US --> GSB[Google Safe Browsing, optional]
   US --> DNS[DNS and WHOIS signals]
   API --> PG[(PostgreSQL incidents and users)]
   API --> RC[(Redis cache and Pub/Sub)]
   RC --> RT[Socket.IO bridge]
   RT -->|new_alert| UI
   API --> AI[Groq report generation, optional]
```

## Tech stack

- Backend: Python, FastAPI, SQLAlchemy, Socket.IO
- Frontend: React, Vite, Tailwind CSS, Socket.IO client
- Local services: PostgreSQL, Redis, MongoDB via Docker Compose
- Integrations: VirusTotal, Google Safe Browsing, WHOIS/DNS, and Groq-hosted Llama reports

## Run locally on Windows

Prerequisites: Python 3.10+, Node.js 18+, and Docker Desktop with Compose enabled.

1. From the repository root, start the local data services:

  ```powershell
  docker compose -f docker/docker-compose.yml up -d
  ```

2. Configure and start the backend:

  ```powershell
  cd backend
  py -3 -m venv venv
  .\venv\Scripts\Activate.ps1
  python -m pip install -r requirements.txt
  Copy-Item .env.example .env
  # Edit .env and add provider keys only if you want those integrations.
  uvicorn app.main:app --reload --port 8000
  ```

3. In a second terminal, start the dashboard:

  ```powershell
  cd frontend
  npm install
  npm run dev
  ```

4. Optionally, in a third terminal, start the unified endpoint agent:

  ```powershell
  python agent/sentinel_agent.py
  ```

The dashboard is served by Vite (normally at `http://localhost:5173`) and the API health check is at `http://localhost:8000/`. The agent monitors the clipboard plus the current user's Downloads and Desktop folders, and authenticates with `AGENT_API_KEY` from `backend/.env`. Do not test with files you do not have permission to analyze.

## Configuration

Copy `backend/.env.example` to `backend/.env`. The backend reads `.env` from its working directory. Set a unique `SECRET_KEY` and configure provider credentials as needed:

- `VIRUSTOTAL_API_KEY` for file hash reputation
- `GOOGLE_SAFE_BROWSING_API_KEY` for URL reputation
- `GROQ_API_KEY` for AI incident reports
- `AGENT_API_KEY` shared secret used by the local endpoint agent for scan requests
- `MAX_UPLOAD_BYTES` maximum accepted upload size (default 25 MB)
- `DEDUPE_WINDOW_MINUTES` window in which repeat detections update one incident (default 60)
- Database URLs and `FRONTEND_ORIGINS` for non-default environments

Missing optional API keys reduce available signals or disable AI report generation. Never commit `.env`, real API keys, or production credentials.

## API overview

All routes except `/`, `/auth/register`, and `/auth/login` require
`Authorization: Bearer <token>`.

- `GET /` — health check (public)
- `POST /auth/register` and `POST /auth/login` — account registration and JWT issuance (public)
- `GET /auth/me` — identity behind the current token
- `POST /scan/file` — multipart file upload and static analysis (HTTP 413 above `MAX_UPLOAD_BYTES`)
- `POST /scan/url` — JSON body such as `{"url":"https://example.com"}`
- `POST /scan/process` and `POST /scan/network` — agent-reported events
- `GET /incidents?limit=50&offset=0` — filtered page of visible incidents; also accepts
  `status`, `risk_level`, `incident_type`, `assigned_to`, and `search`. Returns
  `{"items": [...], "total": N, "limit": N, "offset": N}`.
- `GET /incidents/{id}` — one visible incident, including evidence and the note log
- `PATCH /incidents/{id}` — lifecycle update using any combination of
  `{"status": "acknowledged"}`, `{"assigned_to": "user@example.com"}` (or `null`),
  and `{"note": "investigation note"}`
- `GET /incidents/export.csv` — CSV of the same filtered set (10,000-row cap, formula-safe)
- `GET /monitor/processes` and `GET /monitor/network` — host telemetry
- `POST /monitor/simulate` — development-only demo incident (returns 403 outside `ENV=development`)
- `/socket.io` — authenticated live dashboard transport

Valid statuses are `open`, `acknowledged`, `resolved`, and `false_positive`. Status
transitions are intentionally unconstrained so a mistaken closure can be corrected;
the note log records who changed what and when.

The local agent authenticates scan requests with the `X-Agent-Key` header instead
of a user JWT. Incidents created that way are host-level (`owner_id = NULL`).

Interactive API documentation is available at `http://localhost:8000/docs` while the backend is running.

## Tests

From `backend/`, install pytest if it is not already available, then run:

```powershell
python -m pip install pytest
python -m pytest tests -q
```

The suite covers file analysis, URL analysis, legacy-schema startup migration,
and the incident API (visibility scoping, filters, pagination, lifecycle
validation, CSV escaping, and deduplication). It does not require PostgreSQL or
Redis.

Build the frontend from `frontend/` with `npm run build`.

## Project layout

```text
agent/file_watcher/   Standalone file-watching client
backend/app/api/      Scan, authentication, incident lifecycle, and monitoring endpoints
backend/app/core/     Config, database, startup migrations, JWT, Redis helpers
backend/app/services/ Analysis, persistence, serialization, monitoring, reporting, and alert services
backend/tests/        Analysis, migration, and incident API tests
docker/               Local PostgreSQL, Redis, and MongoDB services
frontend/src/         React dashboard
```

## Presentation brief

Use [CLAUDE_PPT_INSTRUCTIONS.md](CLAUDE_PPT_INSTRUCTIONS.md) as the copy-ready prompt for Claude to prepare a project presentation.
