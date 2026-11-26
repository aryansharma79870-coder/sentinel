import asyncio
import hashlib
import ipaddress

from fastapi import APIRouter, UploadFile, File, Form, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db import get_db
from app.core.security import get_scan_principal
from app.models.models import User

# =========================================================
# FILE ANALYSIS
# =========================================================

from app.services.file_analysis import (
    sha256_of_file,
    shannon_entropy,
    check_virustotal_hash,
    advanced_file_analysis,
    file_checks,
    score_file_risk_detailed,
)
from app.services.network_analysis import analyze_connection
from app.services.process_analysis import analyze_process

# =========================================================
# URL ANALYSIS
# =========================================================

from app.services.url_analysis import analyze_url

# =========================================================
# AI REPORTING + ALERTING
# =========================================================

from app.services.ai_report import generate_incident_report
from app.services.incident_store import record_incident


# =========================================================
# API ROUTER
# =========================================================

router = APIRouter(
    prefix="/scan",
    tags=["scan"],
)


# =========================================================
# URL SCAN REQUEST SCHEMA
# =========================================================

class UrlScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    # Where the agent saw it: "clipboard" (you copied it) or "browser" (you visited it).
    source: str | None = Field(default=None, pattern="^(clipboard|browser)$")
    browser: str | None = Field(default=None, max_length=40)

    @field_validator("url")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("url must not be blank")
        return value


# =========================================================
# FILE SCANNING
# =========================================================

@router.post("/file")
async def scan_file(
    file: UploadFile = File(...),
    source_path: str | None = Form(default=None, max_length=1024),
    principal: User | None = Depends(get_scan_principal),
    db: Session = Depends(get_db),
):
    """
    Scan an uploaded file using multiple static-analysis
    techniques.

    Analysis performed:

    1. SHA-256 hashing
    2. Shannon entropy
    3. VirusTotal hash reputation
    4. File signature / magic bytes
    5. Extension mismatch detection
    6. String extraction
    7. Suspicious string detection
    8. YARA scanning
    9. PE analysis
    10. Suspicious PE import detection
    11. Combined risk scoring

    The uploaded file is analyzed statically.
    It is NOT executed.
    """

    # =====================================================
    # 1. READ THE FILE
    # =====================================================

    # Read the uploaded file into memory as bytes.
    #
    # All of our static-analysis techniques operate on
    # these raw bytes.
    file_bytes = await file.read()

    # Enforce a hard cap before any expensive analysis runs. The bytes are
    # already buffered by Starlette for multipart uploads, so this limit
    # bounds per-request memory rather than total disk exposure.
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    if len(file_bytes) > settings.MAX_UPLOAD_BYTES:
        limit_mb = settings.MAX_UPLOAD_BYTES // (1024 * 1024)
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {limit_mb} MB upload limit",
        )


    # =====================================================
    # 2. BASIC FILE ANALYSIS
    # =====================================================

    # Calculate SHA-256 hash.
    #
    # Think of this as the fingerprint of the file.
    file_hash = sha256_of_file(file_bytes)

    # Calculate Shannon entropy.
    #
    # High entropy can sometimes indicate:
    # - compression
    # - encryption
    # - packing
    # - obfuscation
    #
    # High entropy alone does NOT prove malware.
    # CPU-bound work runs in a worker thread so the event loop (Socket.IO,
    # other requests) stays responsive during large scans.
    entropy = await asyncio.to_thread(shannon_entropy, file_bytes)


    # =====================================================
    # 3. VIRUSTOTAL HASH CHECK
    # =====================================================

    # Check whether this SHA-256 hash is already known
    # by VirusTotal.
    #
    # We send the hash, not the actual file.
    vt_result = await check_virustotal_hash(
        file_hash
    )


    # =====================================================
    # 4. ADVANCED STATIC ANALYSIS
    # =====================================================

    # Run all of the new analysis techniques:
    #
    # - File signature detection
    # - Extension mismatch
    # - String extraction
    # - Suspicious strings
    # - YARA
    # - PE analysis
    # - Suspicious PE imports
    #
    # The file is NEVER executed.
    advanced_result = await asyncio.to_thread(
        advanced_file_analysis,
        file.filename,
        file_bytes,
    )


    # =====================================================
    # 5. FINAL RISK SCORE
    # =====================================================

    # Combine all available signals into one risk score.
    #
    # Inputs:
    #
    #   entropy
    #   VirusTotal result
    #   advanced static-analysis result
    #
    # Output:
    #
    #   score
    #   risk level
    #   reasoning
    risk = score_file_risk_detailed(
        entropy,
        vt_result,
        advanced_result,
    )
    score, level, reasoning = risk["score"], risk["level"], risk["reasoning"]


    # =====================================================
    # 6. PREPARE API RESPONSE
    # =====================================================

    result = {
        # Original filename
        "filename": file.filename,

        # Basic analysis
        "sha256": file_hash,
        "entropy": entropy,
        "virustotal": vt_result,

        # Advanced analysis
        "advanced_analysis": advanced_result,

        # Final risk decision
        "risk_score": score,
        "risk_level": level,
        "reasoning": reasoning,

        # Why: every signal with its points, plus which checks actually ran
        "signals": risk["signals"],
        "categories": risk["categories"],
        "hashes": advanced_result.get("hashes"),
        "checks": file_checks(advanced_result, vt_result),
    }


    # =====================================================
    # 7. AI REPORT + REAL-TIME ALERT
    # =====================================================

    # Only high and critical files generate an alert
    # and AI report.
    ai_report = None

    if level in ("high", "critical"):

        # -------------------------------------------------
        # Generate AI incident report first
        # -------------------------------------------------

        ai_report = await asyncio.to_thread(
            generate_incident_report,
            "malicious_file",
            file.filename,
            score,
            level,
            reasoning,
        )

        # Add AI report to API response.
        result["ai_report"] = ai_report


    # =====================================================
    # 8. SAVE INCIDENT (with evidence + deduplication)
    # =====================================================

    # Every file scan is stored, including LOW-risk files. Re-scanning the same
    # SHA-256 within the dedupe window updates the existing active incident
    # instead of creating a near-duplicate row.
    evidence = {
        "filename": file.filename,
        "sha256": file_hash,
        "size_bytes": len(file_bytes),
        "entropy": entropy,
        "virustotal": vt_result,
        "advanced_analysis": advanced_result,
        "signals": risk["signals"],
        "hashes": advanced_result.get("hashes"),
    }
    # Where the file lives on disk lets "Quarantine" act on it. Only the agent
    # may supply it: a dashboard user must never point quarantine at an
    # arbitrary path on this computer.
    if principal is None and source_path:
        evidence["source_path"] = source_path

    incident, created = record_incident(
        db,
        principal=principal,
        incident_type="malicious_file",
        target=file.filename or "unknown_file",
        risk_score=score,
        risk_level=level,
        reasoning=reasoning,
        ai_report=ai_report,
        evidence=evidence,
        dedupe_key=f"file:{file_hash}",
    )

    # =====================================================
    # 9. ADD INCIDENT ID TO RESPONSE
    # =====================================================

    result["incident_id"] = str(incident.id)
    result["duplicate"] = not created
    result["trusted"] = bool((incident.evidence or {}).get("trusted_by"))


    # =====================================================
    # 10. RETURN FINAL RESULT
    # =====================================================

    return result


# =========================================================
# URL SCANNING
# =========================================================

@router.post("/url")
async def scan_url(
    payload: UrlScanRequest,
    principal: User | None = Depends(get_scan_principal),
    db: Session = Depends(get_db),
):
    """
    Analyze a URL using the existing unified URL-analysis
    pipeline.

    The URL analyzer currently handles the URL-specific
    security techniques configured in url_analysis.py.
    """

    # =====================================================
    # 1. GET URL
    # =====================================================

    url = payload.url.strip()
    visited = payload.source == "browser"
    if visited and principal is not None:
        raise HTTPException(status_code=403, detail="Only the agent reports visited pages")


    # =====================================================
    # 2. RUN URL ANALYSIS
    # =====================================================

    # analyze_url() handles the URL security pipeline.
    # A page you already visited is never fetched again: re-opening it could use up a
    # one-time link (password reset, sign-in) and would double your traffic.
    result = await analyze_url(url, live=not visited)


    # =====================================================
    # 3. GET FINAL RISK INFORMATION
    # =====================================================

    score = result["risk_score"]

    level = result["risk_level"]

    reasoning = result["reasoning"]


    # =====================================================
    # 4. AI REPORT + REAL-TIME ALERT
    # =====================================================

    # Browsing history stays private and the board stays clean: an ordinary page you
    # visited is checked but not filed. Only suspicious ones become cases.
    if visited and level == "low":
        result["recorded"] = False
        result["duplicate"] = False
        result["trusted"] = False
        return result

    ai_report = None

    if level in ("high", "critical"):

        # -------------------------------------------------
        # Generate AI incident report
        # -------------------------------------------------

        ai_report = await asyncio.to_thread(
            generate_incident_report,
            "phishing_url",
            url,
            score,
            level,
            reasoning,
        )

        # Add AI report to response.
        result["ai_report"] = ai_report


    # =====================================================
    # 5. SAVE URL SCAN (with evidence + deduplication)
    # =====================================================

    # Store the individual detector outputs so the risk decision can be
    # reviewed later even if the scoring code changes.
    evidence = {
        "url": url,
        "seen_via": payload.source or "dashboard",
        "browser": payload.browser,
        "domain": result.get("domain"),
        "safe_browsing": result.get("safe_browsing"),
        "typosquat": result.get("typosquat"),
        "domain_age_days": result.get("domain_age_days"),
        "lexical_analysis": result.get("lexical_analysis"),
        "dns_analysis": result.get("dns_analysis"),
        "ml_analysis": result.get("ml_analysis"),
        "structure_analysis": result.get("structure_analysis"),
        "live_analysis": result.get("live_analysis"),
        "signals": result.get("signals"),
    }

    normalized_url = url.rstrip("/").lower()
    url_digest = hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()

    incident, created = record_incident(
        db,
        principal=principal,
        incident_type="phishing_url",
        target=url,
        risk_score=score,
        risk_level=level,
        reasoning=reasoning,
        ai_report=ai_report,
        evidence=evidence,
        dedupe_key=f"url:{url_digest}",
    )

    # =====================================================
    # 6. RETURN INCIDENT ID
    # =====================================================

    result["incident_id"] = str(incident.id)
    result["duplicate"] = not created
    result["trusted"] = bool((incident.evidence or {}).get("trusted_by"))


    # =====================================================
    # 7. RETURN RESULT
    # =====================================================

    return result


# =========================================================
# PROCESS SCANNING
# =========================================================

class ProcessScanRequest(BaseModel):
    process_name: str = Field(min_length=1, max_length=260)
    parent_process: str | None = Field(default=None, max_length=260)
    pid: int | None = Field(default=None, ge=0, le=4_294_967_295)
    command_line: str | None = Field(default=None, max_length=8000)
    exe_path: str | None = Field(default=None, max_length=520)
    reasoning: str | None = Field(default=None, max_length=2000)


@router.post("/process")
def scan_process(
    payload: ProcessScanRequest,
    principal: User | None = Depends(get_scan_principal),
    db: Session = Depends(get_db),
):
    """Analyze a process event from its context and record an incident.

    The verdict comes from who started it, its command line, where it runs
    from and whether it impersonates a Windows process. A bare ``powershell.exe``
    is no longer treated as hostile.
    """
    analysis = analyze_process(
        payload.process_name,
        payload.parent_process,
        payload.command_line,
        payload.exe_path,
    )
    score, level = analysis["score"], analysis["level"]
    reasoning_str = analysis["reasoning"]
    if reasoning_str == "no suspicious behaviour found":
        reasoning_str = f"Process {payload.process_name} inspected: {reasoning_str}"
    target = f"{payload.process_name} (pid {payload.pid})" if payload.pid else payload.process_name

    ai_report = None
    if level in ("high", "critical"):
        ai_report = generate_incident_report("process_anomaly", target, score, level, reasoning_str)

    evidence = {
        "process_name": payload.process_name,
        "parent_process": payload.parent_process,
        "pid": payload.pid,
        "command_line": (payload.command_line or "")[:2000],
        "exe_path": payload.exe_path,
        "agent_note": payload.reasoning,
        "signals": analysis["signals"],
        "facts": analysis.get("facts"),
    }

    cmd_digest = hashlib.sha1((payload.command_line or "").encode("utf-8", "ignore")).hexdigest()[:12]
    incident, created = record_incident(
        db,
        principal=principal,
        incident_type="process_anomaly",
        target=target,
        risk_score=score,
        risk_level=level,
        reasoning=reasoning_str,
        ai_report=ai_report,
        evidence=evidence,
        dedupe_key=f"process:{(payload.parent_process or '').lower()}:{payload.process_name.lower()}:{cmd_digest}",
    )

    return {
        "target": target,
        "risk_score": score,
        "risk_level": level,
        "reasoning": reasoning_str,
        "signals": analysis["signals"],
        "ai_report": ai_report,
        "incident_id": str(incident.id),
        "duplicate": not created,
        "trusted": bool((incident.evidence or {}).get("trusted_by")),
    }


# =========================================================
# NETWORK SCANNING
# =========================================================

class NetworkScanRequest(BaseModel):
    destination_ip: str = Field(min_length=1, max_length=64)
    destination_port: int = Field(ge=1, le=65535)
    protocol: str = Field(default="TCP", pattern="^(?i:tcp|udp)$")
    process_name: str | None = Field(default=None, max_length=260)
    process_path: str | None = Field(default=None, max_length=520)
    beacon: dict | None = None
    reasoning: str | None = Field(default=None, max_length=2000)

    @field_validator("destination_ip")
    @classmethod
    def _valid_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            raise ValueError("destination_ip must be a valid IPv4 or IPv6 address")


@router.post("/network")
def scan_network(
    payload: NetworkScanRequest,
    principal: User | None = Depends(get_scan_principal),
    db: Session = Depends(get_db),
):
    """Analyze an outbound connection in context and record an incident."""
    port = payload.destination_port
    dest = payload.destination_ip

    analysis = analyze_connection(
        dest,
        port,
        payload.protocol,
        process_name=payload.process_name,
        process_path=payload.process_path,
        beacon=payload.beacon,
    )
    score, level = analysis["score"], analysis["level"]
    reasoning_str = analysis["reasoning"]
    if reasoning_str == "nothing suspicious about this connection":
        reasoning_str = f"Network connection to {dest}:{port}: {reasoning_str}"
    target = f"{dest}:{port}"
    if payload.process_name:
        target = f"{target} ({payload.process_name})"

    ai_report = None
    if level in ("high", "critical"):
        ai_report = generate_incident_report("network_anomaly", target, score, level, reasoning_str)

    evidence = {
        "destination_ip": dest,
        "destination_port": port,
        "protocol": payload.protocol,
        "process_name": payload.process_name,
        "process_path": payload.process_path,
        "beacon": payload.beacon,
        "agent_note": payload.reasoning,
        "signals": analysis["signals"],
        "facts": analysis.get("facts"),
    }

    incident, created = record_incident(
        db,
        principal=principal,
        incident_type="network_anomaly",
        target=target,
        risk_score=score,
        risk_level=level,
        reasoning=reasoning_str,
        ai_report=ai_report,
        evidence=evidence,
        dedupe_key=f"network:{dest}:{port}:{payload.protocol.lower()}:{(payload.process_name or '').lower()}",
    )

    return {
        "target": target,
        "risk_score": score,
        "risk_level": level,
        "reasoning": reasoning_str,
        "signals": analysis["signals"],
        "ai_report": ai_report,
        "incident_id": str(incident.id),
        "duplicate": not created,
        "trusted": bool((incident.evidence or {}).get("trusted_by")),
    }


# =========================================================
# RANSOMWARE TRIPWIRE
# =========================================================

from app.services import tripwire_state  # noqa: E402
from app.services.tripwire_analysis import analyze_tripwire  # noqa: E402


class TripwireEvent(BaseModel):
    kind: str = Field(pattern="^(modified|deleted|renamed)$")
    path: str = Field(min_length=1, max_length=520)
    new_path: str | None = Field(default=None, max_length=520)
    entropy_before: float | None = Field(default=None, ge=0, le=8)
    entropy_after: float | None = Field(default=None, ge=0, le=8)


class TripwireSuspect(BaseModel):
    pid: int | None = Field(default=None, ge=0, le=4_294_967_295)
    name: str | None = Field(default=None, max_length=260)
    exe: str | None = Field(default=None, max_length=520)
    command_line: str | None = Field(default=None, max_length=4000)
    started_seconds_ago: float | None = None
    user_writable: bool = False
    open_in_folder: bool = False
    write_mb: float | None = None


class TripwireReport(BaseModel):
    decoy_events: list[TripwireEvent] = Field(default_factory=list, max_length=50)
    decoys_total: int = Field(default=0, ge=0, le=100)
    burst: dict | None = None
    ransom_notes: list[str] = Field(default_factory=list, max_length=20)
    suspect: TripwireSuspect | None = None
    other_candidates: list[TripwireSuspect] = Field(default_factory=list, max_length=5)
    contained: bool = False
    contain_note: str | None = Field(default=None, max_length=500)


class TripwireStatus(BaseModel):
    armed: bool
    decoys: list[dict] = Field(default_factory=list, max_length=50)
    folders: list[str] = Field(default_factory=list, max_length=20)
    auto_suspend: bool = True
    reason: str | None = Field(default=None, max_length=500)


@router.post("/tripwire/status")
def tripwire_status(
    payload: TripwireStatus,
    principal: User | None = Depends(get_scan_principal),
):
    """Heartbeat from the agent: which decoys are planted and watched."""
    if principal is not None:
        raise HTTPException(status_code=403, detail="Only the agent can report tripwire status")
    tripwire_state.update(payload.model_dump())
    return {"ok": True}


@router.post("/tripwire")
def scan_tripwire(
    payload: TripwireReport,
    principal: User | None = Depends(get_scan_principal),
    db: Session = Depends(get_db),
):
    """A decoy file changed: score it as possible ransomware and open a case."""
    if principal is not None:
        raise HTTPException(status_code=403, detail="Only the agent can report tripwire events")
    report = payload.model_dump()
    analysis = analyze_tripwire(report)
    score, level = analysis["score"], analysis["level"]
    suspect = report.get("suspect") or {}
    if suspect.get("name"):
        target = f"{suspect['name']} (pid {suspect.get('pid')})"
    else:
        target = "Tripwire decoy files"

    reasoning_str = analysis["reasoning"]
    ai_report = None
    if level in ("high", "critical"):
        ai_report = generate_incident_report("ransomware", target, score, level, reasoning_str)

    evidence = {
        "decoy_events": report["decoy_events"],
        "decoys_total": report["decoys_total"],
        "burst": report.get("burst"),
        "ransom_notes": report["ransom_notes"],
        "suspect": suspect or None,
        "other_candidates": report["other_candidates"],
        "contained": report["contained"],
        "contain_note": report.get("contain_note"),
        # Flat fields so trust / end-process work like a process case.
        "pid": suspect.get("pid"),
        "process_name": suspect.get("name"),
        "exe_path": suspect.get("exe"),
        "signals": analysis["signals"],
    }
    incident, created = record_incident(
        db,
        principal=None,
        incident_type="ransomware",
        target=target,
        risk_score=score,
        risk_level=level,
        reasoning=reasoning_str,
        ai_report=ai_report,
        evidence=evidence,
        # One case per running culprit: repeat hits from the same process fold in.
        dedupe_key=f"tripwire:{(suspect.get('exe') or suspect.get('name') or 'unknown').lower()}:{suspect.get('pid') or ''}",
    )
    return {
        "target": target,
        "risk_score": score,
        "risk_level": level,
        "reasoning": reasoning_str,
        "signals": analysis["signals"],
        "incident_id": str(incident.id),
        "duplicate": not created,
        "trusted": bool((incident.evidence or {}).get("trusted_by")),
    }
