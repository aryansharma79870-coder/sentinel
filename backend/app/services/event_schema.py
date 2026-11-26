"""
============================================================
SENTINEL - UNIFIED SECURITY EVENT SCHEMA
============================================================

This file is the common language used by all Sentinel
monitoring modules.

Sources:

    FILE
    URL
    DNS
    NETWORK
    PROCESS

All of them can be represented as SecurityEvent objects.

The correlation engine can then connect events using:

    - IP address
    - domain
    - PID
    - process name
    - target
    - time window

This file does not perform detection itself.

It provides:

    SecurityEvent
    create_security_event()
    event_to_dict()
    event_from_dict()
    calculate_risk_level()
    merge_events()
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4
import json


# ============================================================
# CONSTANTS
# ============================================================

EVENT_TYPES = {
    "file",
    "url",
    "dns",
    "network",
    "process",
}

RISK_LEVELS = {
    "low",
    "moderate",
    "high",
    "critical",
}


# ============================================================
# RISK LEVEL
# ============================================================

def calculate_risk_level(score: float) -> str:
    """
    Convert Sentinel's numeric score into a risk level.

    0-19   -> low
    20-49  -> moderate
    50-69  -> high
    70-100 -> critical
    """

    score = max(
        0.0,
        min(
            100.0,
            float(score)
        )
    )

    if score >= 70:
        return "critical"

    if score >= 50:
        return "high"

    if score >= 20:
        return "moderate"

    return "low"


# ============================================================
# SECURITY EVENT
# ============================================================

@dataclass
class SecurityEvent:

    # Unique ID for this event.
    event_id: str = field(
        default_factory=lambda: str(uuid4())
    )

    # Event source type.
    event_type: str = "unknown"

    # Sentinel module that generated it.
    source: str = "unknown"

    # UTC event timestamp.
    timestamp: str = field(
        default_factory=lambda:
        datetime.now(timezone.utc).isoformat()
    )

    # Main target.
    target: Optional[str] = None

    # Domain associated with the event.
    domain: Optional[str] = None

    # IP associated with the event.
    ip: Optional[str] = None

    # Network port.
    port: Optional[int] = None

    # Process ID.
    pid: Optional[int] = None

    # Process executable/name.
    process_name: Optional[str] = None

    # User if available.
    user: Optional[str] = None

    # Sentinel risk score.
    risk_score: float = 0.0

    # Sentinel risk level.
    risk_level: str = "low"

    # Human-readable reasons.
    reasons: List[str] = field(
        default_factory=list
    )

    # Machine-readable indicators.
    indicators: List[str] = field(
        default_factory=list
    )

    # Events found to be related.
    related_event_ids: List[str] = field(
        default_factory=list
    )

    # Additional module-specific information.
    metadata: Dict[str, Any] = field(
        default_factory=dict
    )


# ============================================================
# VALIDATION
# ============================================================

def validate_event(event: SecurityEvent):
    """
    Validate an event before it enters the correlation system.
    """

    if event.event_type not in EVENT_TYPES:
        raise ValueError(
            f"Invalid event type: {event.event_type}"
        )

    if not event.source:
        raise ValueError(
            "Event source cannot be empty."
        )

    if not 0 <= event.risk_score <= 100:
        raise ValueError(
            "Risk score must be between 0 and 100."
        )

    if event.risk_level not in RISK_LEVELS:
        raise ValueError(
            f"Invalid risk level: {event.risk_level}"
        )

    if event.pid is not None and event.pid < 0:
        raise ValueError(
            "PID cannot be negative."
        )

    if event.port is not None:
        if not 0 <= event.port <= 65535:
            raise ValueError(
                "Port must be between 0 and 65535."
            )


# ============================================================
# EVENT CREATION
# ============================================================

def create_security_event(
    event_type: str,
    source: str,
    target: Optional[str] = None,
    domain: Optional[str] = None,
    ip: Optional[str] = None,
    port: Optional[int] = None,
    pid: Optional[int] = None,
    process_name: Optional[str] = None,
    user: Optional[str] = None,
    risk_score: float = 0.0,
    reasons: Optional[List[str]] = None,
    indicators: Optional[List[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> SecurityEvent:

    score = max(
        0.0,
        min(
            100.0,
            float(risk_score)
        )
    )

    event = SecurityEvent(
        event_type=event_type,
        source=source,
        target=target,
        domain=domain,
        ip=ip,
        port=port,
        pid=pid,
        process_name=process_name,
        user=user,
        risk_score=score,
        risk_level=calculate_risk_level(score),
        reasons=list(reasons or []),
        indicators=list(indicators or []),
        metadata=dict(metadata or {}),
    )

    validate_event(event)

    return event


# ============================================================
# DICTIONARY CONVERSION
# ============================================================

def event_to_dict(
    event: SecurityEvent
) -> Dict[str, Any]:

    validate_event(event)

    return asdict(event)


def event_to_json(
    event: SecurityEvent
) -> str:

    return json.dumps(
        event_to_dict(event),
        default=str
    )


def event_from_dict(
    data: Dict[str, Any]
) -> SecurityEvent:

    event = SecurityEvent(
        event_id=data.get(
            "event_id",
            str(uuid4())
        ),

        event_type=data.get(
            "event_type",
            "unknown"
        ),

        source=data.get(
            "source",
            "unknown"
        ),

        timestamp=data.get(
            "timestamp",
            datetime.now(
                timezone.utc
            ).isoformat()
        ),

        target=data.get("target"),

        domain=data.get("domain"),

        ip=data.get("ip"),

        port=data.get("port"),

        pid=data.get("pid"),

        process_name=data.get(
            "process_name"
        ),

        user=data.get("user"),

        risk_score=float(
            data.get(
                "risk_score",
                0
            )
        ),

        risk_level=data.get(
            "risk_level",
            "low"
        ),

        reasons=list(
            data.get(
                "reasons",
                []
            )
        ),

        indicators=list(
            data.get(
                "indicators",
                []
            )
        ),

        related_event_ids=list(
            data.get(
                "related_event_ids",
                []
            )
        ),

        metadata=dict(
            data.get(
                "metadata",
                {}
            )
        )
    )

    validate_event(event)

    return event


# ============================================================
# MERGE EVENTS
# ============================================================

def merge_events(
    events: List[SecurityEvent]
) -> Dict[str, Any]:
    """
    Create a unified representation of multiple correlated
    events.
    """

    if not events:
        return {
            "event_count": 0,
            "events": [],
            "risk_score": 0,
            "risk_level": "low",
            "reasons": [],
        }

    highest_score = max(
        event.risk_score
        for event in events
    )

    # Multiple independent signals increase confidence.
    #
    # We intentionally use diminishing additions instead of
    # simply adding all scores together.
    #
    # This prevents five ordinary LOW events from immediately
    # becoming CRITICAL.

    additional_score = 0

    if len(events) >= 2:
        additional_score += 10

    if len(events) >= 3:
        additional_score += 10

    if len(events) >= 4:
        additional_score += 10

    # Different sources are stronger than repeated events from
    # the same source.

    unique_sources = {
        event.event_type
        for event in events
    }

    if len(unique_sources) >= 2:
        additional_score += 10

    if len(unique_sources) >= 3:
        additional_score += 10

    final_score = min(
        100,
        highest_score + additional_score
    )

    reasons = []

    for event in events:

        for reason in event.reasons:

            if reason not in reasons:
                reasons.append(reason)

    return {
        "event_count": len(events),

        "event_ids": [
            event.event_id
            for event in events
        ],

        "event_types": sorted(
            unique_sources
        ),

        "risk_score": final_score,

        "risk_level": calculate_risk_level(
            final_score
        ),

        "reasons": reasons,

        "events": [
            event_to_dict(event)
            for event in events
        ],
    }


# ============================================================
# SELF TEST
# ============================================================

def run_tests():

    print("=" * 70)
    print(" SENTINEL EVENT SCHEMA TEST")
    print("=" * 70)

    dns = create_security_event(
        event_type="dns",
        source="dns_monitor",
        target="example.xyz",
        domain="example.xyz",
        ip="185.10.10.10",
        risk_score=35,
        reasons=[
            "Suspicious TLD"
        ],
        indicators=[
            "suspicious_tld"
        ]
    )

    network = create_security_event(
        event_type="network",
        source="network_monitor",
        target="185.10.10.10",
        ip="185.10.10.10",
        port=4444,
        pid=1234,
        process_name="powershell.exe",
        risk_score=60,
        reasons=[
            "Suspicious remote port"
        ],
        indicators=[
            "suspicious_port"
        ]
    )

    process = create_security_event(
        event_type="process",
        source="process_monitor",
        target="powershell.exe",
        pid=1234,
        process_name="powershell.exe",
        risk_score=50,
        reasons=[
            "Suspicious process activity"
        ],
        indicators=[
            "suspicious_process"
        ]
    )

    result = merge_events(
        [
            dns,
            network,
            process
        ]
    )

    print()
    print("DNS event:")
    print(
        dns.event_type,
        dns.risk_level
    )

    print()
    print("Network event:")
    print(
        network.event_type,
        network.risk_level
    )

    print()
    print("Process event:")
    print(
        process.event_type,
        process.risk_level
    )

    print()
    print("Merged result:")
    print(
        f"Events: {result['event_count']}"
    )
    print(
        f"Sources: {result['event_types']}"
    )
    print(
        f"Risk: {result['risk_score']}"
    )
    print(
        f"Level: {result['risk_level']}"
    )

    print()
    print("=" * 70)
    print(" EVENT SCHEMA TEST PASSED")
    print("=" * 70)


if __name__ == "__main__":
    run_tests()