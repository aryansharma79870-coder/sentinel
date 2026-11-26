"""
Sentinel AI Incident Report Generator -- running on Groq (free tier).

Groq's API is OpenAI-SDK compatible, so we reuse the standard `openai`
Python package pointed at Groq's endpoint. Genuine drop-in swap; the rest
of the codebase doesn't need to change.

Get a free key (no credit card): https://console.groq.com/keys
Free tier: 30 requests/minute, 14,400/day -- far more than a demo needs.
"""

import logging

from openai import OpenAI

from app.core.config import settings

logger = logging.getLogger(__name__)

MODEL_NAME = settings.GROQ_MODEL

REPORT_SYSTEM_PROMPT = """You are a cybersecurity analyst assistant embedded in Sentinel,
a threat-monitoring platform. Given raw detection data about a single incident, write a
concise, professional incident report suitable for a small business owner or a junior
SOC analyst. Structure your report with these sections:

1. Summary (2-3 sentences, plain language)
2. Technical details (what was detected, and the exact indicators)
3. Likely impact if unaddressed
4. Recommended immediate action
5. MITRE ATT&CK technique (if applicable, with ID and name)

Keep it under 250 words. Do not use markdown headers, just short bolded labels."""


def _get_client() -> OpenAI | None:
    """
    Lazily builds the client only when a key is actually configured.
    IMPORTANT: the openai SDK raises immediately at construction time if
    given an empty api_key -- building it eagerly at import time (like the
    first version of this file did) would crash the ENTIRE backend on
    startup if GROQ_API_KEY isn't set yet, not just this one feature.
    Caught via testing before it reached you.
    """
    if not settings.GROQ_API_KEY:
        return None
    # A short timeout keeps a slow provider from stalling the scan request.
    return OpenAI(
        api_key=settings.GROQ_API_KEY,
        base_url="https://api.groq.com/openai/v1",
        timeout=30.0,
        max_retries=1,
    )


def _fallback_report(incident_type: str, target: str, risk_score: float,
                     risk_level: str, reasoning: str, reason: str) -> str:
    """Plain, useful report when the AI provider is unavailable."""
    return (
        f"[AI report unavailable -- {reason}]\n\n"
        f"Summary: Sentinel detected a {risk_level}-risk {incident_type} "
        f"on '{target}' with a risk score of {risk_score}/100.\n\n"
        f"Technical details: {reasoning}\n\n"
        "Recommended action: isolate or block the target, verify it through "
        "your normal security process, and review the incident in the "
        "Sentinel dashboard."
    )


def generate_incident_report(incident_type: str, target: str, risk_score: float,
                              risk_level: str, reasoning: str) -> str:
    """
    Sends structured detection data to a free Groq-hosted model and gets
    back a human-readable, professional incident report. Degrades
    gracefully (no crash) if no key is configured yet.
    """
    client = _get_client()
    if client is None:
        return _fallback_report(
            incident_type, target, risk_score, risk_level, reasoning,
            "no GROQ_API_KEY configured",
        )

    user_message = f"""Incident type: {incident_type}
Target: {target}
Risk score: {risk_score}/100
Risk level: {risk_level}
Detection reasoning: {reasoning}

Write the incident report."""

    try:
        response = client.chat.completions.create(
            model=MODEL_NAME,
            max_tokens=500,
            messages=[
                {"role": "system", "content": REPORT_SYSTEM_PROMPT},
                {"role": "user", "content": user_message},
            ],
        )
        content = response.choices[0].message.content
        return content or _fallback_report(
            incident_type, target, risk_score, risk_level, reasoning,
            "empty response from AI provider",
        )
    except Exception as exc:
        # A provider outage or retired model must never turn a successful
        # detection into a failed scan.
        logger.exception("Groq report generation failed: %s", exc)
        return _fallback_report(
            incident_type, target, risk_score, risk_level, reasoning,
            "AI provider error",
        )
