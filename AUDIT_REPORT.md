# Sentinel: Project Audit Report

Audited: 2026-11-17. Scope: backend (FastAPI), agent, frontend (React), ML, Docker, docs.
Method: read the core code, ran the test suite (28 passed), and probed detectors with sample inputs.
Nothing in the project was modified.

## 1. Verdict

Sentinel is a solid, honest prototype. The architecture is clear: agent, API, PostgreSQL, Redis, Socket.IO, dashboard.
Auth, owner-scoped incidents, dedupe, lifecycle, CSV export and graceful degradation are all done well.
The 28 tests pass. The main weaknesses are:

1. Roughly 270 KB of detection code is never used.
2. A few real bugs (below).
3. Detection quality that produces false positives in a live demo.
4. Demo-day risks (Redis, Mongo, API keys, sync calls blocking the server).

## 2. Bugs and issues, by priority

### P1: fix before the demo (small, safe changes)

| # | Issue | Where | Impact | Fix |
|---|---|---|---|---|
| 1 | **Agent scans the backend folder and rescans its own output.** `WATCH_FOLDERS` includes `backend/`, and the backend rewrites `dns_history.json`, `network_history.json` and `threat_intelligence_cache.json`. `on_modified` fires on every write. | `agent/sentinel_agent.py:56-60, 106` | Alert spam and a feedback loop during the demo. Also scans `.env`, which contains your keys. | Remove the backend folder from `WATCH_FOLDERS`. Debounce `on_modified`. Skip `.json`, `.log` and `.db`. |
| 2 | **Blocking calls inside `async def` endpoints.** `generate_incident_report` (sync OpenAI client, up to 30 s plus a retry), `record_incident` (sync DB), and `advanced_file_analysis` (CPU-bound YARA, PE and regex) all run on the event loop. | `api/scan.py` `scan_file`, `scan_url` | While one scan runs, the whole server, including Socket.IO and the dashboard, freezes. A slow Groq call stalls everything. | Wrap in `await asyncio.to_thread(...)`, or make the endpoints plain `def`. |
| 3 | **Alerts broadcast to every connected user.** `broadcast_direct` and the Redis listener emit `new_alert` to all sockets. The alert may belong to another user (`owner_id`). | `realtime.py`, `alerting.py` | Breaks the "per-user isolation" claim from your own overview doc. A second logged-in user sees someone else's file names and URLs. | Put each socket in a room `user:<id>` on connect, and emit to the owner's room plus a `host` room. |
| 4 | **Alerts delivered twice when Redis is up.** `notify_alert` publishes to Redis (the listener emits) and also calls `broadcast_direct`. | `alerting.py:30-38` | Double chime and double toast. The frontend dedupes the list by id but not the sound or toast. | Emit directly only when the Redis publish returns `False`. |
| 5 | **Typosquat false positives.** `sbs.com` is flagged as mimicking `sbi` (distance 1). Short brands (`sbi`, `chase`) match many real words. | `url_analysis.py:184` | Legitimate sites show as "mimics a brand". | Require `len(brand) >= 6` for distance-based matching. Use an exact-match allowlist for short brands. Skip when the registered domain is a known brand. |
| 6 | **Suspicious-string rules are too loose.** `-enc` matches `-encrypt`, and `startup` matches any text containing "startup". | `file_analysis.py:222-250` | False positives on harmless documents and binaries. | Use word-boundary regex, for example `\s-e(nc(odedcommand)?)?\s`. Require `\\...\\startup\\` style paths. |
| 7 | **No input validation on scan payloads.** `destination_ip`, `destination_port`, `protocol` and `process_name` accept anything. URL length is unbounded (DNS, WHOIS and Levenshtein run on it). | `api/scan.py` request models | 500 errors and wasted work on garbage input. | Use `ipaddress.ip_address`, `Field(ge=1, le=65535)`, and `max_length` on strings and URLs. |
| 8 | **Weak password rules and bcrypt limits.** No minimum length. bcrypt silently truncates at 72 bytes. `passlib 1.7.4` is unmaintained and breaks with `bcrypt>=4.1`. | `api/auth.py`, `requirements.txt` | Weak accounts. Environment breakage on a fresh install. | Add `Field(min_length=8, max_length=72)`. Pin `bcrypt==4.0.1` in `requirements.txt`. |
| 9 | **`requirements.txt` is incomplete and unpinned.** `pefile` is unpinned. `pytest`, `bcrypt` and `anyio` are missing or loose. Python 3.13 is used, but `numpy 2.1.3` and `scikit-learn 1.5.2` are old pins. | `backend/requirements.txt` | A fresh install on a new laptop may fail. | Run `pip freeze > requirements.lock` on the working venv. Add `requirements-dev.txt`. |

### P2: fix soon

| # | Issue | Where |
|---|---|---|
| 10 | **~270 KB of dead code.** `security_event_bridge.py` (48 KB), `correlation_engine.py` (53 KB), `dns_monitor.py` (73 KB), `dns_process_correlator.py` (40 KB), `threat_intelligence.py` (27 KB), `network_monitor.py`, `process_monitor.py`, `event_schema.py` and `file_watcher.py`. `main.py` and the API routes never import them, and only these files import each other. Their JSON caches (`dns_history.json` and others) are also stale. | `backend/app/services/` |
| 11 | **Backup and stray files.** `scan_backup.py`, `url_analysis_backup.py`, the duplicate `agent/network_monitor.py`, `agent/process_monitor.py` and `agent/file_watcher/`, a duplicate `.pytest_cache`, `sentinel_notepad_test.exe` (360 KB test binary) and `trusted_domains.json` (empty `[]`). Both zips and the full `venv` (about 26,000 files) sit in the project folder. | repo-wide |
| 12 | **Secrets hygiene.** `backend/.env` holds real VirusTotal, Safe Browsing, Groq and agent keys. It is ignored by `.gitignore`, but it sits inside a OneDrive-synced folder and inside the zips. | `backend/.env` |
| 13 | **Hard-coded values.** `BACKEND_URL = "http://localhost:8000"` in `App.jsx:4`. Default `SECRET_KEY` and the docker DB password are dev values. | `App.jsx`, `config.py`, `docker-compose.yml` |
| 14 | **Silent exception handling.** Many `except Exception: pass` blocks in the agent and `alerting.py`. The agent shows a "Process Anomaly" toast with score 85 even when the POST to the backend fails. | `agent/sentinel_agent.py:271-273, 312-314` |
| 15 | **Unbounded in-memory sets.** `seen_spawns` and `reported_conns` only grow. The network key is `(ip, port)` only, so the same C2 port is never re-reported after the first hit. | `agent/sentinel_agent.py` |
| 16 | **Detection logic is duplicated** in three places: `scan.py`, `monitor.py` and the agent (the port list, suspicious process list and spawn pairs). | all three |
| 17 | **Single 112 KB `App.jsx`.** No error boundary, no tests, no routing. Hard to maintain. | `frontend/src/App.jsx` |
| 18 | **Sync Redis `scan_iter` loop** on every incident write. It is fine at demo scale but slow with many keys. | `redis_utils.cache_clear` |
| 19 | **No rate limiting, no TLS, no Alembic migrations, no CI.** Already listed as "not yet" in your overview, which is honest. | whole project |
| 20 | **MongoDB is provisioned and connected but unused.** `db.py` creates a `MongoClient` that nothing queries. | `db.py`, `docker-compose.yml` |

### P3: minor
- Pydantic v2 deprecation: use `model_config` instead of `class Config` (`config.py`).
- `url_features` and `scoring_url` are not covered by tests.
- No tests for `monitor.py`, the auth endpoints, or the agent.
- `PROJECT_OVERVIEW.md:56` says `url_model.joblib` is not present, but the file exists (307 KB) and `ml/RESULTS.md` documents a trained model. **Update this before presenting.** Say "ML classifier available: HistGradientBoosting, test ROC-AUC 0.917 on the host-only feature set".
- `PROJECT_OVERVIEW.md` says "Last verified 2026-11-16"; re-check the rows after your changes.
- `PROJECT_OVERVIEW.md` lists "Royalty-free dataset / model metrics: not implemented", but `ml/RESULTS.md` and `ml/metrics*.json` exist. Update that row too.

## 3. What is already good (say this in the presentation)
- JWT on every API, agent key with constant-time compare, Socket.IO handshake auth.
- Owner-scoped incidents and dedupe scoped per owner.
- Evidence envelope with first/last seen and an occurrence counter.
- CSV export is formula-injection safe.
- Upload size limit and empty-file check.
- Every external dependency degrades gracefully (Redis, VT, Safe Browsing, Groq, ML).
- Simulation is disabled outside `ENV=development` and labelled `[SIMULATED]`.
- Honest ML write-up: grouped split by registered domain, and the path/`www.` leakage found and removed.
- Tests: 28 pass in under 3 seconds.

## 4. Improvements that make it useful to a real user

| Idea | Value | Effort |
|---|---|---|
| **Windows service / tray app** for the agent (PyInstaller + `pywin32` or NSSM) | It runs on boot without a terminal | Medium |
| **Quarantine and block actions**: move a file to quarantine, kill a process (`psutil`), block an IP through Windows Firewall (`netsh`), always behind user confirmation | Turns a detector into a response tool | Medium |
| **Authenticode signature check** (`signify` or `WinVerifyTrust`) and a trusted-publisher allowlist | Cuts false positives on real signed software | Medium |
| **Process command-line and hash inspection** (`psutil.cmdline()`, hash the exe, VT lookup) | Catches `powershell -enc ...` | Low |
| **Email notifications and webhooks** (SMTP, Slack, Telegram, Discord) | Alerts reach the user off-screen | Low |
| **Browser extension** that scans the link before you click | Real-time phishing protection | Medium |
| **MITRE ATT&CK tagging in structured form** (not only the AI text) with a dashboard heatmap | Looks professional | Low |
| **Analytics dashboard**: incidents per day, top risk types, false-positive rate (Recharts or Chart.js) | Strong for a viva | Low |
| **Dockerise backend and frontend** (`Dockerfile` + compose profile) | One-command start | Low |
| **CI** (GitHub Actions: pytest, ruff, `npm run build`) | Quality signal | Low |
| **Ruff + mypy + pre-commit** | Code quality | Low |
| **Rate limiting** (`slowapi`) and **Alembic** migrations | Production readiness | Low to Medium |
| **Use the unused services** (threat-intel from OTX, the correlation engine) or delete them | Real intelligence, or a smaller codebase | Medium |
| **Sandbox detonation** (CAPE or Hybrid Analysis API) | Dynamic analysis | High |
| **Add MalwareBazaar / abuse.ch URLhaus feeds** (free, no key) | Free local threat intel | Low |

## 5. Plan

### Tonight (about 2 hours, low risk)
1. Fix #1 (agent watch folders), #4 (double delivery), #5 and #6 (false positives), #7 (validation).
2. Fix #2 with `asyncio.to_thread` on the AI report call only.
3. Update `PROJECT_OVERVIEW.md` rows for the ML model and the dataset.
4. Rerun `pytest`. Start the full stack once, end to end.
5. Rehearse the demo: start Postgres and Redis, backend, frontend, agent. Then run the simulation button, a URL scan and a file scan.

### Do not change tonight
- The dead services (#10): move them to a `_unused/` folder instead of deleting.
- Anything in the auth flow or migrations.
- Frontend structure.

### Demo-day safety
- Keep the API keys valid. Check that Groq is still reachable and `GROQ_MODEL` still exists.
- Turn the agent off if you only show the dashboard, or fix #1 first.
- Have the `[SIMULATED]` demo button as a fallback if the network is down.
- Know the honest limits: user-mode only, static analysis only, rule-based scoring and no kernel hooks. The overview already says this.

## 6. Likely viva questions to prepare
- Why host-only ML features? (Answer: dataset bias, see `ml/RESULTS.md`.)
- What happens if Redis or Postgres is down?
- How do you avoid false positives? (Be honest about #5 and #6, and state that they are now fixed if you fix them.)
- How is a user's data isolated from others?
- Why is this not a replacement for antivirus?
