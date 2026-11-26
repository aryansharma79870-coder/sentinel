# 🛡️ Sentinel — Project Overview

> **Accuracy note:** this document describes what the repository actually does today.
> It is the source of truth for the viva/presentation. If a feature is not listed as
> "Implemented" below, do not claim it exists. Last verified against the code on 2026-11-16.

---

## 1. What Sentinel is

Sentinel is a **multi-engine endpoint scanner with a durable incident pipeline and a
real-time dashboard**. A user-mode Windows agent watches the clipboard, selected folders,
running processes, and outbound connections. Files and URLs are analysed by local static
techniques plus optional cloud threat-intelligence APIs. Findings are stored in
PostgreSQL, published over Redis, and pushed to a React dashboard through Socket.IO.

It is a **monitoring and triage prototype**, not a kernel-level EDR agent, and not a
replacement for antivirus. That framing is accurate and defensible.

---

## 2. Scope: what this project is and is not

**It is:**
- A working static-analysis scanner for files and URLs.
- A real incident store with live dashboard updates.
- A demonstration of combining local heuristics with external reputation services.
- A clear example of an alerting architecture (PostgreSQL + Redis + Socket.IO).

**It is not (yet):**
- A trained-ML product — no model artifact is shipped.
- A hardened production service — authentication is enforced, but there is no
  TLS, no rate limiting, and no versioned (Alembic) migration history.
- A live network sensor — the topology diagram is illustrative.
- An OS service — the agent is started manually in a terminal.
- A sandbox or an automatic containment tool.

---

## 3. Implemented capabilities

| Area | Status | Notes |
|---|---|---|
| File hashing (SHA-256) | ✅ Implemented | `services/file_analysis.py` |
| Shannon entropy | ✅ Implemented | Score contribution, not proof of malware |
| Magic-byte / extension mismatch | ✅ Implemented | Catches renamed executables |
| String extraction + suspicious strings | ✅ Implemented | Rule-based |
| YARA scanning | ✅ Implemented | `app/yara_rules/sentinel_rules.yar` |
| PE parsing + import inspection | ✅ Implemented | `pefile`; **no Authenticode verification** |
| VirusTotal **hash** lookup | ✅ Implemented | Optional; requires `VIRUSTOTAL_API_KEY` |
| Google Safe Browsing | ✅ Implemented | Optional; requires `GOOGLE_SAFE_BROWSING_API_KEY` |
| Typosquatting + suspicious TLD checks | ✅ Implemented | Brand list + TLD list |
| WHOIS domain age | ✅ Implemented | Optional network dependency |
| DNS intelligence | ✅ Implemented | `services/dns_analysis.py` |
| URL lexical features | ✅ Implemented | `services/url_features.py` |
| ML URL classification | ⚠️ Not available | `url_model.joblib` is not present; the API reports the signal as unavailable |
| Process scanning endpoint | ✅ Implemented | `/scan/process` |
| Network connection scanning endpoint | ✅ Implemented | `/scan/network` |
| Clipboard URL watcher | ✅ Implemented | Win32 via `ctypes`; agent must be running |
| Folder file watcher | ✅ Implemented | `watchdog`; agent must be running |
| Desktop toast + audio chime | ✅ Implemented | Tkinter + `winsound` |
| Incident persistence | ✅ Implemented | PostgreSQL via SQLAlchemy |
| Structured evidence | ✅ Implemented | Detector output stored as JSON `evidence` with first/last-seen and occurrence count |
| Incident deduplication | ✅ Implemented | Repeat detections within `DEDUPE_WINDOW_MINUTES` update one active incident per owner |
| Incident lifecycle | ✅ Implemented | `PATCH /incidents/{id}`: acknowledge, resolve, false-positive, reopen, assign, audit notes |
| Filtering, search, pagination | ✅ Implemented | Server-side `status`, `risk_level`, `incident_type`, `assigned_to`, `search`, `limit`, `offset` |
| CSV export | ✅ Implemented | `GET /incidents/export.csv`, formula-injection safe, 10,000-row cap |
| Upload size limit | ✅ Implemented | `MAX_UPLOAD_BYTES` (default 25 MB); oversized uploads return 413 |
| Redis cache + pub/sub | ✅ Implemented | Cache TTL 30s; best-effort delivery; app keeps working if Redis is down |
| Socket.IO live updates | ✅ Implemented | Admin-origin restricted |
| React dashboard | ✅ Implemented | History, lifecycle actions, live feed, scanner, monitoring |
| AI incident reports | ✅ Implemented | Groq; model configurable via `GROQ_MODEL` |
| JWT issue (register/login) | ✅ Implemented | `POST /auth/register`, `POST /auth/login`, `GET /auth/me` |
| JWT enforcement on APIs | ✅ Implemented | Scans, incidents, monitoring require a bearer token |
| Per-user incident isolation | ✅ Implemented | Dashboard incidents are owner-scoped; agent events are host-level (`owner_id = NULL`) and shared |
| Agent authentication | ✅ Implemented | Shared `AGENT_API_KEY` header for host-level scans |
| Socket.IO authentication | ✅ Implemented | Connection rejected without a valid JWT |
| Royalty-free dataset / model metrics | ❌ Not implemented | Planned academic deliverable |
| Network topology visualiser | ⚠️ Illustrative | Labelled "ILLUSTRATIVE — NOT LIVE" |
| MongoDB threat-intel store | ⚠️ Provisioned only | Not used by application code |
| Database migrations | ⚠️ Partial | Idempotent, dialect-aware startup migrations; no Alembic version history |
| CI / Dockerfiles for app services | ❌ Not implemented | Compose only starts databases |

---

## 4. Architecture

```mermaid
flowchart LR
    subgraph Host["Endpoint host (Windows, user-mode)"]
        CLIP["Clipboard URL watcher"]
        FILES["Folder watcher (watchdog)"]
        PROC["Process polling (psutil)"]
        NET["Port checks (psutil)"]
        TOAST["Desktop toast (tkinter)"]
    end

    subgraph API["Sentinel backend (FastAPI)"]
        SCAN["/scan/file, /scan/url, /scan/process, /scan/network"]
        AUTH["/auth/register, /auth/login"]
        INC["/incidents"]
        MON["/monitor/processes, /monitor/network"]
        ENG["File + URL analysis engines"]
        AI["Groq report generation (optional)"]
    end

    subgraph Data["Data layer"]
        PG[("PostgreSQL: users + incidents")]
        RD[("Redis: cache + pub/sub")]
    end

    UI["React dashboard"]
    SIO["Socket.IO bridge"]

    CLIP --> SCAN
    FILES --> SCAN
    PROC --> SCAN
    NET --> SCAN
    SCAN --> ENG
    SCAN --> AI
    SCAN --> PG
    SCAN --> RD
    RD --> SIO
    SIO --> UI
    UI --> INC
    INC --> PG
    MON --> UI
    AI -. report text .-> TOAST
```

**Design notes that are genuinely correct:**
- PostgreSQL is the durable source of truth; Redis is only cache and best-effort transport.
- An incident is committed **before** it is broadcast, so a Redis outage never loses it.
- `record_incident()` is the single write path for HTTP scans and background monitors: it applies owner-scoped deduplication, builds the evidence envelope, commits, then notifies. `notify_alert()` broadcasts an already-saved row, so no caller creates duplicate incidents.
- Deduplication never crosses an owner boundary: agent scans only collapse against host-level rows, and a logged-in user only against their own.
- CORS for both FastAPI and Socket.IO is restricted to configured frontend origins.
- Redis failures are logged once and degrade to database reads plus client polling; they do not raise to the caller.

---

## 5. Detection engines

### 5.1 File analysis (`services/file_analysis.py`)

1. SHA-256 fingerprint.
2. Shannon entropy (0–8) with weighted score contribution.
3. Magic-byte detection and extension-mismatch check.
4. Printable-string extraction and suspicious-string rules.
5. YARA rules compiled at scan time.
6. PE header parsing: sections, per-section entropy, imported DLLs, suspicious imports.
7. Optional VirusTotal hash reputation (hash only; the file is never uploaded).
8. Weighted 0–100 score mapped to `low / moderate / high / critical`, with reasoning text.

The file is **never executed**.

### 5.2 URL analysis (`services/url_analysis.py`)

1. Google Safe Browsing v4 lookup (optional).
2. Typosquatting distance against a brand list.
3. WHOIS domain age (optional).
4. Suspicious-TLD and HTTPS checks.
5. Lexical feature extraction.
6. DNS record analysis.
7. Optional ML prediction — **currently unavailable** because no model artifact is shipped.

An unavailable signal is explicitly **not** treated as evidence of safety.

### 5.3 Process and network checks

- Process scan: name-based rules plus CPU thresholds.
- Network scan: established connections matched against a list of common C2 ports
  (`4444`, `6667`, `31337`, `1337`, …).
- These are heuristics, not behavioural detection. There is no kernel driver.

### 5.4 AI reporting (`services/ai_report.py`)

- Uses Groq's OpenAI-compatible endpoint.
- Model is configurable with `GROQ_MODEL` (default `openai/gpt-oss-120b`).
- Produces a plain-English incident narrative and remediation guidance.
- Falls back to a deterministic text report when the API is unavailable, so a scan never fails because of the LLM.

---

## 6. Data flow

1. Agent or dashboard submits a scan.
2. The relevant engine produces a score, level, and reasoning.
3. High/critical findings request an AI report; every finding is persisted.
4. `record_incident()` looks for a recent active incident with the same
   `dedupe_key` **in the same owner scope**. If one exists it increments the
   occurrence counter, keeps the highest score, and stores the newest raw
   evidence; otherwise it inserts a new row.
5. The row is committed to PostgreSQL with `status = open`.
6. Redis cache keys are invalidated and the incident is published to `sentinel:alerts`.
7. `realtime.py` forwards it to Socket.IO clients as `new_alert`.
8. The dashboard merges by incident ID, so a reconnect + history reload does not duplicate rows.
9. Analysts change state with `PATCH /incidents/{id}`. The API appends to the note
   log and pushes `incident_updated`, so every open dashboard reflects the change.

---

## 7. Dashboard

- **Overview:** live counters, recent incidents, quick URL check.
- **Threats:** server-side status filter, debounced search, CSV export, and the incident queue.
- **Incident detail:** risk and status badges, occurrence count, assignee, raw evidence viewer,
  and case actions (acknowledge, resolve, false positive, reopen, assign/unassign) plus
  an append-only investigation note log.
- **Scanner:** upload a file or submit a URL.
- **Monitoring:** live process and connection tables, plus the clearly-labelled static topology diagram.
- **Auth:** register/login screen. The JWT is stored, attached to every API request, and validated by the backend. An expired token returns the user to the login screen. Socket.IO connections are authenticated with the same token.

---

## 8. How to run

### 1. Data services

```powershell
docker compose -f docker/docker-compose.yml up -d
```

### 2. Backend

```powershell
cd backend
.\venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --port 8000
```

### 3. Frontend

```powershell
cd frontend
npm install
npm run dev
```

### 4. Agent (separate terminal)

```powershell
.\backend\venv\Scripts\python.exe agent\sentinel_agent.py
```

The agent authenticates with the shared `AGENT_API_KEY` from `backend/.env`.
The dashboard requires a registered account; every API call carries the issued JWT.

Dashboard: `http://localhost:5173` · API docs: `http://localhost:8000/docs`

---

## 9. Verification status

| Check | Result |
|---|---|
| Backend tests (`pytest`) | 28 passing: file analysis, URL analysis, legacy-schema migrations, incident list/export/lifecycle/dedupe API |
| Frontend production build | `npm run build` succeeds |
| API end-to-end script | 23/23 checks passed against a SQLite test database: auth, dedupe, lifecycle, filters, CSV, agent isolation, upload cap |
| Docker services | Compose definitions unchanged; **not re-verified** in the latest session because Docker Desktop was unavailable |
| PostgreSQL startup migration | Logic is dialect-aware; the legacy `resolved → status` path is covered by tests on SQLite, but the PostgreSQL path has not been re-run since Docker became unavailable |
| Live alert end-to-end | Verified earlier: scan → DB row → Socket.IO → dashboard |
| API access control | Verified: protected routes return 401 without a token; agent key accepted |
| ML classifier | Not verifiable — model artifact absent |

---

## 10. Known limitations (state these openly)

1. **No trained ML model is included.** The URL pipeline reports the ML signal as unavailable. Either ship a trained model with metrics or describe ML as future work.
2. **Host-level agent events are shared.** Incidents created by the agent have `owner_id = NULL` and are visible to every authenticated user on the installation. User-initiated scans remain private to their owner.
3. **The network diagram is illustrative.** It is labelled as such in the UI. Real connections are shown in the Network Connections panel.
4. **The agent is user-mode and manually started.** It is not a Windows service and offers no kernel-level visibility.
5. **Migrations are startup scripts, not Alembic.** They are idempotent and cover the known legacy schema, but there is no revision history, no downgrade path, and multi-process startup relies on the statements being safe to repeat.
6. **No rate limiting or TLS.** Authentication is enforced, but the deployment remains local-use only. `SECRET_KEY` and all provider keys must be rotated before wider exposure.
7. **Several large modules are not reachable from the running app** (`security_event_bridge.py`, `dns_monitor.py`, `correlation_engine.py`, `dns_process_correlator.py`, `threat_intelligence.py`, `event_schema.py`, `network_monitor.py`, `file_watcher.py`, `process_monitor.py`). They should be integrated or removed before submission.
8. **No CI and no application Dockerfiles.** Compose starts PostgreSQL, Redis, and MongoDB; the backend and frontend are run manually.
9. **Rule-based process/network detection** is intentionally simple and can be evaded.
10. **Redis is optional but degrades behaviour.** Without Redis, list responses bypass the cache and live alerts rely on the in-process Socket.IO broadcast, so a multi-worker deployment needs Redis for cross-process delivery.

---

## 11. Roadmap to a complete project

**Priority 1 — correctness and credibility**
- ~~Enforce JWT auth on all non-auth routes; populate and filter by `owner_id`.~~ ✅ Done
- ~~Attach the token from the frontend and authenticate Socket.IO connections.~~ ✅ Done
- ~~Persist structured `evidence` JSON and a `dedupe_key`.~~ ✅ Done
- ~~Timezone-aware timestamps and database indexes.~~ ✅ Done
- ~~Idempotent startup migration for existing databases.~~ ✅ Done

**Priority 2 — product depth**
- ~~Incident lifecycle: acknowledge / resolve / false-positive, assignment, notes.~~ ✅ Done
- ~~Server-side filtering, search, pagination, and CSV export.~~ ✅ Done
- ~~Upload size limits and deduplication.~~ ✅ Done
- Rate limiting on auth and scan endpoints.

**Priority 3 — academic contribution**
- Train the URL classifier on a public phishing dataset.
- Report accuracy, precision, recall, F1, ROC-AUC, and a confusion matrix.
- Add an evaluation chapter comparing rule-only vs. ML-assisted detection.

**Priority 4 — engineering hygiene**
- Remove or integrate unreachable modules.
- Alembic revision history, GitHub Actions CI.
- Dockerfiles for backend and frontend.

---

## 12. Repository map

```text
agent/                     Windows agent + toast notifier
backend/app/api/           scan, auth, incidents (lifecycle/CSV), monitor routers
backend/app/services/      analysis engines, incident_store, serialization, alerting, AI reports
backend/app/models/        SQLAlchemy models and lifecycle constants
backend/app/core/          config, database, startup migrations, JWT, Redis helpers
backend/tests/             analysis, migration, and incident API tests
docker/                    PostgreSQL, Redis, MongoDB
frontend/src/              React dashboard with case-management UI
ml/heuristics/             Isolation Forest experiment (not wired into the app)
```

---

*This overview is intentionally conservative. Every "Implemented" row has matching code;
every "Not implemented" row is a known gap scheduled in the roadmap.*
