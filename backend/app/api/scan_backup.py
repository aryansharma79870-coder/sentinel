
from fastapi import APIRouter, UploadFile, File, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.models.models import Incident

from app.services.file_analysis import (
    sha256_of_file,
    shannon_entropy,
    check_virustotal_hash,
    score_file_risk,
)

from app.services.url_analysis import (
    check_safe_browsing,
    typosquat_check,
    get_domain_age_days,
    score_url_risk,
)

from app.services.ai_report import generate_incident_report
from app.services.alerting import publish_alert

from urllib.parse import urlparse


# API router for all scanning endpoints
router = APIRouter(prefix="/scan", tags=["scan"])


# Request body schema for URL scanning
class UrlScanRequest(BaseModel):
    url: str


# ---------------------------------------------------------
# FILE SCANNING
# ---------------------------------------------------------
@router.post("/file")
async def scan_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    # Read uploaded file into memory
    file_bytes = await file.read()

    # Calculate file hash and entropy
    file_hash = sha256_of_file(file_bytes)
    entropy = shannon_entropy(file_bytes)

    # Check the file hash using VirusTotal
    vt_result = await check_virustotal_hash(file_hash)

    # Calculate risk score, level, and explanation
    score, level, reasoning = score_file_risk(
        entropy, vt_result
    )

    # Prepare the API response
    result = {
        "filename": file.filename,
        "sha256": file_hash,
        "entropy": entropy,
        "virustotal": vt_result,
        "risk_score": score,
        "risk_level": level,
        "reasoning": reasoning,
    }

    # Generate AI report and publish alert for high-risk files
    ai_report = None

    if level in ("high", "critical"):
        publish_alert(
            "malicious_file",
            file.filename,
            score,
            level,
            reasoning,
        )

        ai_report = generate_incident_report(
            "malicious_file",
            file.filename,
            score,
            level,
            reasoning,
        )

        result["ai_report"] = ai_report

    # Save EVERY file scan to PostgreSQL, regardless of risk level
    incident = Incident(
        incident_type="malicious_file",
        target=file.filename or "unknown_file",
        risk_score=score,
        risk_level=level,
        reasoning=reasoning,
        ai_report=ai_report,
    )

    db.add(incident)
    db.commit()
    db.refresh(incident)

    # Return the saved incident ID so we can verify persistence
    result["incident_id"] = str(incident.id)

    return result


# ---------------------------------------------------------
# URL SCANNING
# ---------------------------------------------------------
@router.post("/url")
async def scan_url(
    payload: UrlScanRequest,
    db: Session = Depends(get_db),
):
    # Extract URL and domain
    url = payload.url
    domain = urlparse(url).netloc

    # Run URL security checks
    safe_browsing = await check_safe_browsing(url)
    typosquat = typosquat_check(domain)
    domain_age = get_domain_age_days(domain)

    # Calculate risk score, level, and explanation
    score, level, reasoning = score_url_risk(
        url,
        safe_browsing,
        typosquat,
        domain_age,
    )

    # Prepare the API response
    result = {
        "url": url,
        "domain": domain,
        "safe_browsing": safe_browsing,
        "typosquat": typosquat,
        "domain_age_days": domain_age,
        "risk_score": score,
        "risk_level": level,
        "reasoning": reasoning,
    }

    # Generate AI report and publish alert for high-risk URLs
    ai_report = None

    if level in ("high", "critical"):
        publish_alert(
            "phishing_url",
            url,
            score,
            level,
            reasoning,
        )

        ai_report = generate_incident_report(
            "phishing_url",
            url,
            score,
            level,
            reasoning,
        )

        result["ai_report"] = ai_report

    # Save EVERY URL scan to PostgreSQL, regardless of risk level
    incident = Incident(
        incident_type="phishing_url",
        target=url,
        risk_score=score,
        risk_level=level,
        reasoning=reasoning,
        ai_report=ai_report,
    )

    db.add(incident)
    db.commit()
    db.refresh(incident)

    # Return the saved incident ID so we can verify persistence
    result["incident_id"] = str(incident.id)

    return result