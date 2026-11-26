# 🛡️ Sentinel — Complete Run & Presentation Guide

## 1. Why You Did Not See the Notification Before & How It Is Fixed

1. **Backend Filtering Fixed**:
   - Previously, [`backend/app/api/scan.py`](file:///c:/Users/ASUS/OneDrive/Desktop/sentinel_improved/sentinel/backend/app/api/scan.py) was set to only broadcast alerts if `level in ("high", "critical")`.
   - If you copied a normal link (like `https://google.com`) or created a simple text file, Sentinel evaluated it as **Low (0/100 Safe)** and remained completely silent.
   - **Fix**: The backend and agent now notify for **ALL scans**:
     - Safe items: Display green confirmation `✅ Sentinel Verified Safe: 0/100`.
     - Malicious items: Display red warning `🚨 Sentinel Threat Detected: 85/100`.

2. **On-Screen Floating Toast Engine (Immune to Windows Focus Assist)**:
   - Windows 10/11 often suppresses or hides balloon tips when Focus Assist or Do Not Disturb is on.
   - **Fix**: [`agent/sentinel_agent.py`](file:///c:/Users/ASUS/OneDrive/Desktop/sentinel_improved/sentinel/agent/sentinel_agent.py) now launches a **real Tkinter floating on-screen dark card** at the bottom-right of your screen + plays a sound chime. This floats above all applications and **cannot be silenced by Windows**.

3. **Flexible URL Capture**:
   - The clipboard grabber now catches links with or without `http://` (e.g. `paypa1-security.xyz`, `www.google.com`, `http://...`).

---

## 2. Network Path Illustration (not a live capture)

Under **System Monitoring → Network Path Illustration** there is a static SVG diagram of how Sentinel's components relate to each other. It is **explicitly labelled "ILLUSTRATIVE — NOT LIVE"** and must be described that way during a presentation.

- **Central node:** the local host running the agent, API, and dashboard.
- **Surrounding nodes:** PostgreSQL, Redis, Google Safe Browsing, the Groq report engine, VirusTotal, the local gateway, DNS, and one example C2 destination.
- **Example C2 node:** uses the documentation address `198.51.100.24:4444` (RFC 5737). It is a drawing, not a detection.
- **What is real:** the **Network Connections** panel is populated from `psutil.net_connections()` on the host. If the host has no established connections, the API returns an empty list rather than invented data.
- **Presentation rule:** never claim the diagram shows live traffic, latency, or byte counts. Those values are illustrative or intentionally shown as `—`.

### Demo simulation endpoint

`POST /monitor/simulate` exists for presentations only. It is disabled unless `ENV=development`, and every incident it creates is stored with a `[SIMULATED]` prefix and a `[Demo simulation]` note so it can never be confused with real telemetry.

---

## 3. Exact Step-by-Step Instructions to Run

### Step 1: Start Databases (Terminal 1)
Open PowerShell:
```powershell
cd "C:\Users\ASUS\OneDrive\Desktop\sentinel_improved\sentinel"
docker compose -f docker/docker-compose.yml up -d
```

### Step 2: Start the Backend (Terminal 2)
Open a new PowerShell:
```powershell
cd "C:\Users\ASUS\OneDrive\Desktop\sentinel_improved\sentinel\backend"
.\venv\Scripts\Activate.ps1
python run.py
```
Use `python run.py` rather than plain `uvicorn` on Windows: it avoids a Windows asyncio
bug where one dropped connection leaves the server running but refusing all requests.
(For development with auto-reload you can still use `uvicorn app.main:app --reload --port 8000`.)
*(Confirms: `[Sentinel Realtime] Subscribed to Redis channel 'sentinel:alerts'`. On a
first run against an older database you will also see the number of startup migration
statements applied; a fresh database applies none.)*

### Step 3: Start the Web Dashboard (Terminal 3)
Open a new PowerShell:
```powershell
cd "C:\Users\ASUS\OneDrive\Desktop\sentinel_improved\sentinel\frontend"
npm run dev
```
1. Open **http://localhost:5173** in Chrome / Edge.
2. Sign in or create an account.
3. Click **"🔔 Enable Laptop Screen Alerts"** in the top navigation bar.

### Step 4: Run the Auto-Monitor Agent (Terminal 4)
Open a new PowerShell:
```powershell
cd "C:\Users\ASUS\OneDrive\Desktop\sentinel_improved\sentinel"
.\backend\venv\Scripts\python.exe agent\sentinel_agent.py
```
*Immediately upon launch, an on-screen toast will slide in at the bottom-right corner of your laptop screen with an audio chime confirming active protection.*

---

### Quick troubleshooting: Terminal 1 and Terminal 2

- **Terminal 1 says "failed to connect to the Docker daemon" / "npipe ... not found":** Docker Desktop is not running. Start Docker Desktop, wait for the engine to finish starting, then re-run `docker compose -f docker/docker-compose.yml up -d`. Confirm with `docker compose -f docker/docker-compose.yml ps` — all three containers should be `Up` (Postgres and Redis marked `healthy`). In PowerShell, Docker's normal progress lines can appear in red; that is a PowerShell stderr quirk, not a failure — trust `docker compose ps`.
- **Terminal 2 says "only one usage of each socket address is normally permitted" / port 8000 in use:** the backend is already running from an earlier terminal. Do **not** start a second copy. Check it with `curl http://localhost:8000/` (expect `{"status":"online",...}`) or open http://localhost:8000/docs. To restart cleanly, find and stop the old process first:
  ```powershell
  Get-NetTCPConnection -LocalPort 8000 -State Listen |
    ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
  cd "C:\Users\ASUS\OneDrive\Desktop\sentinel_improved\sentinel\backend"
  .\venv\Scripts\Activate.ps1
  python run.py
  ```
- **Dashboard does not open:** use **http://localhost:5173** exactly. This Vite setup listens on `localhost`; `http://127.0.0.1:5173` may refuse the connection.

---

## 4. How to Test & See the Notifications Immediately

1. **Test URL Clipboard Grabber**:
   - Highlight and copy this malicious link (`Ctrl + C`):
     `http://paypa1-security-update.xyz/login`
   - Terminal 4 logs: `[Auto-URL] 🌐 Grabbed URL from clipboard`.
   - An on-screen floating dark-mode card pops up in the bottom-right of your laptop screen with a sound chime!
   - Now copy a normal safe link (`https://google.com` or `www.google.com`).
   - A green `✅ Sentinel URL Verified Safe (0/100)` card appears!

2. **Test File Grabber**:
   - Copy or save `sentinel_notepad_test.exe` into your `Downloads` folder.
   - Terminal 4 logs: `[Auto-File] 📁 Intercepted new file`.
   - The analysis card pops up with the risk score and PE header detections.

3. **Test the Monitoring panels**:
   - Go to the Dashboard → Click **Monitoring** in the left sidebar.
   - The **Network Connections** panel shows real established connections reported by the host.
   - The **Network Path Illustration** tab is a labelled static diagram, not live packet capture.

4. **Test the incident lifecycle and deduplication**:
   - Scan the same file or URL twice. The second API response returns `duplicate: true`,
     and the incident's **Occurrences** counter increments instead of creating a second row
     (dedupe window: `DEDUPE_WINDOW_MINUTES`, default 60).
   - Open **Threats** → click an incident → **Acknowledge**, **Resolve**, **False positive**,
     or **Reopen**, assign it to yourself, and add an investigation note.
   - The status filter, search box, and **Export CSV** button all use the same server-side
     filters, so the exported file matches what is on screen.
