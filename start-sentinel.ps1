<#
  Sentinel launcher.

  Usage (PowerShell, from the project folder):
    .\start-sentinel.ps1              # start backend + agent, both hidden
    .\start-sentinel.ps1 -Install     # also register the agent to start at login
    .\start-sentinel.ps1 -Uninstall   # remove the login entry
    .\start-sentinel.ps1 -Stop        # stop backend + agent

  Requires: backend\venv, and Postgres/Redis running (docker compose up -d in .\docker).
  Logs: .\logs\backend.log and .\logs\agent.log
#>
param([switch]$Install, [switch]$Uninstall, [switch]$Stop)

$root    = Split-Path -Parent $MyInvocation.MyCommand.Path
$backend = Join-Path $root "backend"
$python  = Join-Path $backend "venv\Scripts\python.exe"
$pythonw = Join-Path $backend "venv\Scripts\pythonw.exe"
$agent   = Join-Path $root "agent\sentinel_agent.py"
$logs    = Join-Path $root "logs"
$taskName = "SentinelAgent"

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "Removed login entry '$taskName'."
    return
}

if ($Stop) {
    Get-CimInstance Win32_Process |
        Where-Object { $_.CommandLine -match 'sentinel_agent\.py|app\.main:app' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Write-Host "Stopped Sentinel backend and agent."
    return
}

if (-not (Test-Path $python)) { throw "Missing $python. Create the venv and install requirements first." }
New-Item -ItemType Directory -Force $logs | Out-Null

if ($Install) {
    # Agent only; start the backend yourself or with this script. SENTINEL_QUIET
    # suppresses the startup popup when launched automatically.
    $action = New-ScheduledTaskAction -Execute "cmd.exe" `
        -Argument "/c set SENTINEL_QUIET=1 && `"$pythonw`" `"$agent`"" -WorkingDirectory $root
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Force | Out-Null
    Write-Host "Agent will now start at login ('$taskName'). Remove with -Uninstall."
}

# Backend (hidden)
Start-Process -FilePath $python -WorkingDirectory $backend -WindowStyle Hidden `
    -ArgumentList "run.py" `
    -RedirectStandardOutput (Join-Path $logs "backend.log") `
    -RedirectStandardError  (Join-Path $logs "backend.err.log")

Start-Sleep -Seconds 3

# Agent (hidden)
$env:SENTINEL_QUIET = "1"
Start-Process -FilePath $python -WorkingDirectory $root -WindowStyle Hidden `
    -ArgumentList $agent `
    -RedirectStandardOutput (Join-Path $logs "agent.log") `
    -RedirectStandardError  (Join-Path $logs "agent.err.log")

Write-Host "Sentinel is running in the background."
Write-Host "Dashboard: start the frontend (cd frontend; npm run dev) and open http://localhost:5173"
Write-Host "Logs: $logs"
