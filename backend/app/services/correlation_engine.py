"""
======================================================================
SENTINEL - SECURITY CORRELATION ENGINE
======================================================================

This is the central correlation layer of Sentinel.

Individual Sentinel modules generate SecurityEvent objects:

    DNS
    NETWORK
    PROCESS
    FILE
    URL

This engine connects events that appear to belong to the same
security activity.

Example:

    DNS
       suspicious-example.xyz
              |
              v
    NETWORK
       10.10.10.50:4444
              |
              v
    PROCESS
       powershell.exe / PID 12345

Instead of treating these as three completely separate signals,
Sentinel creates one:

    CORRELATED SECURITY INCIDENT

The incident is:

    1. Published to Redis
    2. Stored in PostgreSQL
    3. Available to the dashboard through the existing alert system

IMPORTANT ARCHITECTURE
----------------------

event_schema.py
    |
    +---- SecurityEvent
    |
    v
correlation_engine.py
    |
    +---- CorrelatedIncident
    |
    +---- Redis
    |
    +---- PostgreSQL
======================================================================
"""

# ======================================================================
# STANDARD LIBRARY
# ======================================================================

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

import json
import threading
import time


# ======================================================================
# REDIS
# ======================================================================

try:
    import redis
except ImportError:
    redis = None


# ======================================================================
# SENTINEL EVENT SCHEMA
# ======================================================================

from app.services.event_schema import (
    SecurityEvent,
    calculate_risk_level,
    event_to_dict,
)


# ======================================================================
# CONFIGURATION
# ======================================================================

# How long two events can be apart and still be considered related.
CORRELATION_WINDOW_SECONDS = 120

# How long the same incident should be suppressed.
DEDUP_SECONDS = 300

# Redis channel used by Sentinel alerts.
REDIS_ALERT_CHANNEL = "sentinel:alerts"


# ======================================================================
# CORRELATED INCIDENT
# ======================================================================

@dataclass
class CorrelatedIncident:
    """
    Represents multiple SecurityEvents that have been correlated
    into one security incident.
    """

    # Unique incident ID.
    incident_id: str

    # UTC creation time.
    created_at: str

    # Final risk score.
    risk_score: float

    # Final risk level.
    risk_level: str

    # IDs of events involved in the incident.
    event_ids: List[str]

    # Event types involved.
    #
    # Example:
    #
    # ["dns", "network", "process"]
    #
    event_types: List[str]

    # All human-readable reasons.
    reasons: List[str]

    # Reasons generated specifically by correlation.
    correlation_reasons: List[str]

    # Main target.
    primary_target: Optional[str] = None

    # Main IP.
    primary_ip: Optional[str] = None

    # Main process.
    primary_process: Optional[str] = None

    # Main PID.
    primary_pid: Optional[int] = None

    # Complete event information.
    events: List[Dict[str, Any]] = field(
        default_factory=list
    )


# ======================================================================
# CORRELATION ENGINE
# ======================================================================

class CorrelationEngine:
    """
    Central engine that receives SecurityEvent objects and correlates
    related activity.
    """

    # ==================================================================
    # INITIALIZATION
    # ==================================================================

    def __init__(
        self,
        correlation_window_seconds: int = CORRELATION_WINDOW_SECONDS,
        dedup_seconds: int = DEDUP_SECONDS,
    ):
        """
        Create a new correlation engine.
        """

        self.correlation_window_seconds = (
            correlation_window_seconds
        )

        self.dedup_seconds = dedup_seconds

        # --------------------------------------------------------------
        # Events currently kept in memory.
        # --------------------------------------------------------------

        self.events: List[SecurityEvent] = []

        # --------------------------------------------------------------
        # Recently generated incidents.
        # --------------------------------------------------------------

        self.recent_incidents: List[
            CorrelatedIncident
        ] = []

        # --------------------------------------------------------------
        # Duplicate incident fingerprints.
        #
        # Example:
        #
        # fingerprint -> timestamp
        # --------------------------------------------------------------

        self.incident_history: Dict[
            str,
            float
        ] = {}

        # --------------------------------------------------------------
        # Thread safety.
        # --------------------------------------------------------------

        self.lock = threading.RLock()

        # --------------------------------------------------------------
        # Redis.
        # --------------------------------------------------------------

        self.redis_client = self._create_redis_client()

        print(
            "[CORRELATION] Engine initialized."
        )

    # ==================================================================
    # REDIS CONNECTION
    # ==================================================================

    def _create_redis_client(self):
        """
        Create a Redis client.

        Sentinel already uses Redis, so we try to use the existing
        REDIS_URL from the application settings.
        """

        if redis is None:

            print(
                "[CORRELATION] redis package is not installed."
            )

            return None

        # --------------------------------------------------------------
        # Try Sentinel configuration first.
        # --------------------------------------------------------------

        redis_url = "redis://localhost:6379/0"

        try:

            from app.core.config import settings

            configured_url = getattr(
                settings,
                "REDIS_URL",
                None,
            )

            if configured_url:
                redis_url = configured_url

        except Exception:

            # ----------------------------------------------------------
            # Fallback to localhost Redis.
            # ----------------------------------------------------------

            pass

        # --------------------------------------------------------------
        # Create connection.
        # --------------------------------------------------------------

        try:

            client = redis.from_url(
                redis_url,
                decode_responses=True,
            )

            # Test connection.
            client.ping()

            return client

        except Exception as exc:

            print(
                "[CORRELATION] "
                "Redis connection unavailable:",
                exc,
            )

            return None

    # ==================================================================
    # TIMESTAMP CONVERSION
    # ==================================================================

    @staticmethod
    def _event_timestamp(
        event: SecurityEvent,
    ) -> float:
        """
        Convert SecurityEvent timestamp into Unix timestamp.
        """

        try:

            timestamp_value = event.timestamp

            # ----------------------------------------------------------
            # Convert trailing Z into +00:00.
            # ----------------------------------------------------------

            if timestamp_value.endswith("Z"):

                timestamp_value = (
                    timestamp_value[:-1]
                    + "+00:00"
                )

            timestamp = datetime.fromisoformat(
                timestamp_value
            )

            # ----------------------------------------------------------
            # If timestamp has no timezone, assume UTC.
            # ----------------------------------------------------------

            if timestamp.tzinfo is None:

                timestamp = timestamp.replace(
                    tzinfo=timezone.utc
                )

            return timestamp.timestamp()

        except Exception:

            # ----------------------------------------------------------
            # If timestamp is invalid, use current time.
            # ----------------------------------------------------------

            return time.time()

    # ==================================================================
    # CLEAN OLD EVENTS
    # ==================================================================

    def _cleanup_old_events(self):
        """
        Remove events outside the correlation window.
        """

        current_time = time.time()

        cutoff = (
            current_time
            - self.correlation_window_seconds
        )

        self.events = [
            event
            for event in self.events
            if self._event_timestamp(event)
            >= cutoff
        ]

    # ==================================================================
    # SAFE VALUE COMPARISON
    # ==================================================================

    @staticmethod
    def _same_value(
        first: Optional[Any],
        second: Optional[Any],
    ) -> bool:
        """
        Safely compare two optional values.
        """

        if first is None:
            return False

        if second is None:
            return False

        first_value = str(
            first
        ).strip().lower()

        second_value = str(
            second
        ).strip().lower()

        if not first_value:
            return False

        if not second_value:
            return False

        return first_value == second_value

    # ==================================================================
    # RELATIONSHIP CHECKS
    # ==================================================================

    def _events_share_ip(
        self,
        first: SecurityEvent,
        second: SecurityEvent,
    ) -> bool:
        """
        Check whether two events share an IP.
        """

        return self._same_value(
            first.ip,
            second.ip,
        )

    # ------------------------------------------------------------------

    def _events_share_domain(
        self,
        first: SecurityEvent,
        second: SecurityEvent,
    ) -> bool:
        """
        Check whether two events share a domain.
        """

        return self._same_value(
            first.domain,
            second.domain,
        )

    # ------------------------------------------------------------------

    def _events_share_pid(
        self,
        first: SecurityEvent,
        second: SecurityEvent,
    ) -> bool:
        """
        Check whether two events share a PID.
        """

        if first.pid is None:
            return False

        if second.pid is None:
            return False

        return first.pid == second.pid

    # ------------------------------------------------------------------

    def _events_share_process(
        self,
        first: SecurityEvent,
        second: SecurityEvent,
    ) -> bool:
        """
        Check whether two events share the same process.
        """

        return self._same_value(
            first.process_name,
            second.process_name,
        )

    # ------------------------------------------------------------------

    def _events_share_target(
        self,
        first: SecurityEvent,
        second: SecurityEvent,
    ) -> bool:
        """
        Check whether two events share the same target.
        """

        return self._same_value(
            first.target,
            second.target,
        )

    # ==================================================================
    # RELATIONSHIP REASONS
    # ==================================================================

    def _relationship_reasons(
        self,
        first: SecurityEvent,
        second: SecurityEvent,
    ) -> List[str]:
        """
        Explain why two events are considered related.
        """

        reasons: List[str] = []

        # --------------------------------------------------------------
        # Same IP.
        # --------------------------------------------------------------

        if self._events_share_ip(
            first,
            second,
        ):

            reasons.append(
                "Multiple security events share the same IP."
            )

        # --------------------------------------------------------------
        # Same domain.
        # --------------------------------------------------------------

        if self._events_share_domain(
            first,
            second,
        ):

            reasons.append(
                "Multiple security events share the same domain."
            )

        # --------------------------------------------------------------
        # Same PID.
        # --------------------------------------------------------------

        if self._events_share_pid(
            first,
            second,
        ):

            reasons.append(
                "Multiple events are associated with the same PID."
            )

        # --------------------------------------------------------------
        # Same process.
        # --------------------------------------------------------------

        if self._events_share_process(
            first,
            second,
        ):

            reasons.append(
                "Multiple events are associated with the same process."
            )

        # --------------------------------------------------------------
        # Same target.
        # --------------------------------------------------------------

        if self._events_share_target(
            first,
            second,
        ):

            reasons.append(
                "Multiple security events share the same target."
            )

        # --------------------------------------------------------------
        # DNS + Network.
        # --------------------------------------------------------------

        event_types = {
            first.event_type,
            second.event_type,
        }

        if event_types == {
            "dns",
            "network",
        }:

            reasons.append(
                "DNS activity is correlated with network activity."
            )

        # --------------------------------------------------------------
        # Network + Process.
        # --------------------------------------------------------------

        if event_types == {
            "network",
            "process",
        }:

            reasons.append(
                "Network activity is correlated with process activity."
            )

        # --------------------------------------------------------------
        # DNS + Process.
        # --------------------------------------------------------------

        if event_types == {
            "dns",
            "process",
        }:

            reasons.append(
                "DNS activity is correlated with process activity."
            )

        # --------------------------------------------------------------
        # File + Process.
        # --------------------------------------------------------------

        if event_types == {
            "file",
            "process",
        }:

            reasons.append(
                "File activity is correlated with process activity."
            )

        # --------------------------------------------------------------
        # URL + Network.
        # --------------------------------------------------------------

        if event_types == {
            "url",
            "network",
        }:

            reasons.append(
                "URL activity is correlated with network activity."
            )

        return reasons

    # ==================================================================
    # FIND RELATED EVENTS
    # ==================================================================

    def _find_related_events(
        self,
        event: SecurityEvent,
    ) -> List[SecurityEvent]:
        """
        Find existing events related to the new event.
        """

        related_events: List[
            SecurityEvent
        ] = []

        current_timestamp = (
            self._event_timestamp(event)
        )

        for previous_event in self.events:

            # ----------------------------------------------------------
            # Never compare event with itself.
            # ----------------------------------------------------------

            if (
                previous_event.event_id
                == event.event_id
            ):

                continue

            previous_timestamp = (
                self._event_timestamp(
                    previous_event
                )
            )

            # ----------------------------------------------------------
            # Check time window.
            # ----------------------------------------------------------

            time_difference = abs(
                current_timestamp
                - previous_timestamp
            )

            if (
                time_difference
                > self.correlation_window_seconds
            ):

                continue

            # ----------------------------------------------------------
            # Check relationship.
            # ----------------------------------------------------------

            related = False

            if self._events_share_ip(
                event,
                previous_event,
            ):

                related = True

            elif self._events_share_domain(
                event,
                previous_event,
            ):

                related = True

            elif self._events_share_pid(
                event,
                previous_event,
            ):

                related = True

            elif self._events_share_process(
                event,
                previous_event,
            ):

                related = True

            elif self._events_share_target(
                event,
                previous_event,
            ):

                related = True

            if related:

                related_events.append(
                    previous_event
                )

        # --------------------------------------------------------------
        # Include current event.
        # --------------------------------------------------------------

        related_events.append(
            event
        )

        return related_events

    # ==================================================================
    # BUILD INCIDENT
    # ==================================================================

    def _build_incident(
        self,
        events: List[SecurityEvent],
    ) -> Optional[CorrelatedIncident]:
        """
        Convert related events into a CorrelatedIncident.
        """

        if len(events) < 2:

            return None

        # --------------------------------------------------------------
        # Remove duplicate events.
        # --------------------------------------------------------------

        unique_events: List[
            SecurityEvent
        ] = []

        seen_event_ids = set()

        for event in events:

            if event.event_id in seen_event_ids:
                continue

            seen_event_ids.add(
                event.event_id
            )

            unique_events.append(
                event
            )

        if len(unique_events) < 2:

            return None

        # --------------------------------------------------------------
        # Highest individual event score.
        # --------------------------------------------------------------

        highest_score = max(
            event.risk_score
            for event in unique_events
        )

        # --------------------------------------------------------------
        # Event source types.
        # --------------------------------------------------------------

        unique_event_types = sorted(
            {
                event.event_type
                for event in unique_events
            }
        )

        # --------------------------------------------------------------
        # Correlation score.
        #
        # We use controlled additions instead of adding every event
        # score together.
        # --------------------------------------------------------------

        correlation_score = 0.0

        if len(unique_events) >= 2:

            correlation_score += 10

        if len(unique_events) >= 3:

            correlation_score += 10

        if len(unique_events) >= 4:

            correlation_score += 10

        if len(unique_event_types) >= 2:

            correlation_score += 10

        if len(unique_event_types) >= 3:

            correlation_score += 10

        # --------------------------------------------------------------
        # Detect shared properties.
        # --------------------------------------------------------------

        shared_ip = False
        shared_domain = False
        shared_pid = False
        shared_process = False
        shared_target = False

        for index, first in enumerate(
            unique_events
        ):

            for second in unique_events[
                index + 1:
            ]:

                if self._events_share_ip(
                    first,
                    second,
                ):

                    shared_ip = True

                if self._events_share_domain(
                    first,
                    second,
                ):

                    shared_domain = True

                if self._events_share_pid(
                    first,
                    second,
                ):

                    shared_pid = True

                if self._events_share_process(
                    first,
                    second,
                ):

                    shared_process = True

                if self._events_share_target(
                    first,
                    second,
                ):

                    shared_target = True

        # --------------------------------------------------------------
        # Add relationship bonuses.
        # --------------------------------------------------------------

        if shared_ip:

            correlation_score += 10

        if shared_domain:

            correlation_score += 5

        if shared_pid:

            correlation_score += 10

        if shared_process:

            correlation_score += 5

        if shared_target:

            correlation_score += 5

        # --------------------------------------------------------------
        # Final score.
        # --------------------------------------------------------------

        final_score = min(
            100.0,
            float(
                highest_score
                + correlation_score
            ),
        )

        # --------------------------------------------------------------
        # Collect event reasons.
        # --------------------------------------------------------------

        reasons: List[str] = []

        for event in unique_events:

            for reason in event.reasons:

                if reason not in reasons:

                    reasons.append(
                        reason
                    )

        # --------------------------------------------------------------
        # Collect correlation reasons.
        # --------------------------------------------------------------

        correlation_reasons: List[str] = []

        for index, first in enumerate(
            unique_events
        ):

            for second in unique_events[
                index + 1:
            ]:

                pair_reasons = (
                    self._relationship_reasons(
                        first,
                        second,
                    )
                )

                for reason in pair_reasons:

                    if (
                        reason
                        not in correlation_reasons
                    ):

                        correlation_reasons.append(
                            reason
                        )

        # --------------------------------------------------------------
        # Add correlation reasons to main reasons.
        # --------------------------------------------------------------

        all_reasons = list(
            reasons
        )

        for reason in correlation_reasons:

            if reason not in all_reasons:

                all_reasons.append(
                    reason
                )

        # --------------------------------------------------------------
        # Determine primary IP.
        # --------------------------------------------------------------

        ip_counts: Dict[
            str,
            int
        ] = {}

        for event in unique_events:

            if event.ip:

                ip_value = str(
                    event.ip
                )

                ip_counts[ip_value] = (
                    ip_counts.get(
                        ip_value,
                        0,
                    )
                    + 1
                )

        primary_ip = None

        if ip_counts:

            primary_ip = max(
                ip_counts,
                key=ip_counts.get,
            )

        # --------------------------------------------------------------
        # Determine primary PID.
        # --------------------------------------------------------------

        pid_counts: Dict[
            int,
            int
        ] = {}

        for event in unique_events:

            if event.pid is not None:

                pid_counts[event.pid] = (
                    pid_counts.get(
                        event.pid,
                        0,
                    )
                    + 1
                )

        primary_pid = None

        if pid_counts:

            primary_pid = max(
                pid_counts,
                key=pid_counts.get,
            )

        # --------------------------------------------------------------
        # Determine primary process.
        # --------------------------------------------------------------

        process_counts: Dict[
            str,
            int
        ] = {}

        for event in unique_events:

            if event.process_name:

                process_name = str(
                    event.process_name
                )

                process_counts[
                    process_name
                ] = (
                    process_counts.get(
                        process_name,
                        0,
                    )
                    + 1
                )

        primary_process = None

        if process_counts:

            primary_process = max(
                process_counts,
                key=process_counts.get,
            )

        # --------------------------------------------------------------
        # Determine primary target.
        #
        # Highest-risk event gets priority.
        # --------------------------------------------------------------

        highest_risk_event = max(
            unique_events,
            key=lambda event:
            event.risk_score,
        )

        primary_target = (
            highest_risk_event.target
            or highest_risk_event.domain
            or highest_risk_event.ip
            or highest_risk_event.process_name
            or "multiple"
        )

        # --------------------------------------------------------------
        # Create incident.
        # --------------------------------------------------------------

        incident = CorrelatedIncident(

            incident_id=(
                "INC-"
                + uuid4().hex[:16]
            ),

            created_at=(
                datetime.now(
                    timezone.utc
                ).isoformat()
            ),

            risk_score=final_score,

            risk_level=calculate_risk_level(
                final_score
            ),

            event_ids=[
                event.event_id
                for event in unique_events
            ],

            event_types=unique_event_types,

            reasons=all_reasons,

            correlation_reasons=(
                correlation_reasons
            ),

            primary_target=primary_target,

            primary_ip=primary_ip,

            primary_process=primary_process,

            primary_pid=primary_pid,

            events=[
                event_to_dict(event)
                for event in unique_events
            ],
        )

        return incident

    # ==================================================================
    # INCIDENT FINGERPRINT
    # ==================================================================

    def _incident_fingerprint(
        self,
        incident: CorrelatedIncident,
    ) -> str:
        """
        Create a stable string used for duplicate detection.

        IMPORTANT:

        str.join() receives ONE iterable.

        We intentionally create a list first.

        This avoids the previous:

            str.join() takes exactly one argument

        error.
        """

        event_types = ",".join(
            sorted(
                set(
                    incident.event_types
                )
            )
        )

        correlation_reasons = ",".join(
            sorted(
                set(
                    incident.correlation_reasons
                )
            )
        )

        # --------------------------------------------------------------
        # IMPORTANT:
        #
        # join receives exactly ONE list.
        # --------------------------------------------------------------

        fingerprint_parts = [
            event_types,

            str(
                incident.primary_ip
                or ""
            ).lower(),

            str(
                incident.primary_pid
                or ""
            ),

            str(
                incident.primary_process
                or ""
            ).lower(),

            str(
                incident.primary_target
                or ""
            ).lower(),

            str(
                incident.risk_level
                or ""
            ).lower(),

            correlation_reasons,
        ]

        return "|".join(
            fingerprint_parts
        )

    # ==================================================================
    # DUPLICATE CHECK
    # ==================================================================

    def _is_duplicate(
        self,
        incident: CorrelatedIncident,
    ) -> bool:
        """
        Check whether an equivalent incident was already generated
        recently.
        """

        fingerprint = (
            self._incident_fingerprint(
                incident
            )
        )

        current_time = time.time()

        # --------------------------------------------------------------
        # Remove expired fingerprints.
        # --------------------------------------------------------------

        expired_keys = []

        for key, timestamp in (
            self.incident_history.items()
        ):

            if (
                current_time
                - timestamp
                > self.dedup_seconds
            ):

                expired_keys.append(
                    key
                )

        for key in expired_keys:

            self.incident_history.pop(
                key,
                None,
            )

        # --------------------------------------------------------------
        # Check current fingerprint.
        # --------------------------------------------------------------

        previous_time = (
            self.incident_history.get(
                fingerprint
            )
        )

        if previous_time is None:

            return False

        if (
            current_time
            - previous_time
            <= self.dedup_seconds
        ):

            return True

        return False

    # ==================================================================
    # REMEMBER INCIDENT
    # ==================================================================

    def _remember_incident(
        self,
        incident: CorrelatedIncident,
    ):
        """
        Save incident in memory.
        """

        fingerprint = (
            self._incident_fingerprint(
                incident
            )
        )

        self.incident_history[
            fingerprint
        ] = time.time()

        self.recent_incidents.append(
            incident
        )

        # --------------------------------------------------------------
        # Prevent unlimited memory growth.
        # --------------------------------------------------------------

        if len(
            self.recent_incidents
        ) > 100:

            self.recent_incidents = (
                self.recent_incidents[-100:]
            )

    # ==================================================================
    # ADD EVENT
    # ==================================================================

    def add_event(
        self,
        event: SecurityEvent,
    ) -> Optional[CorrelatedIncident]:
        """
        Add one SecurityEvent.

        Returns:

            None
                if no correlation exists.

            CorrelatedIncident
                if multiple related events are found.
        """

        # --------------------------------------------------------------
        # Validate object type.
        # --------------------------------------------------------------

        if not isinstance(
            event,
            SecurityEvent,
        ):

            raise TypeError(
                "event must be a SecurityEvent instance."
            )

        with self.lock:

            # ----------------------------------------------------------
            # Remove stale events.
            # ----------------------------------------------------------

            self._cleanup_old_events()

            # ----------------------------------------------------------
            # Find related events BEFORE adding current event.
            # ----------------------------------------------------------

            related_events = (
                self._find_related_events(
                    event
                )
            )

            # ----------------------------------------------------------
            # Add current event to memory.
            # ----------------------------------------------------------

            self.events.append(
                event
            )

            # ----------------------------------------------------------
            # A single event cannot form an incident.
            # ----------------------------------------------------------

            if len(
                related_events
            ) <= 1:

                return None

            # ----------------------------------------------------------
            # Build correlated incident.
            # ----------------------------------------------------------

            incident = self._build_incident(
                related_events
            )

            if incident is None:

                return None

            # ----------------------------------------------------------
            # Duplicate suppression.
            # ----------------------------------------------------------

            if self._is_duplicate(
                incident
            ):

                print(
                    "[CORRELATION] "
                    "Duplicate incident suppressed."
                )

                return None

            # ----------------------------------------------------------
            # Remember.
            # ----------------------------------------------------------

            self._remember_incident(
                incident
            )

            # ----------------------------------------------------------
            # Redis.
            # ----------------------------------------------------------

            self._publish_incident(
                incident
            )

            # ----------------------------------------------------------
            # PostgreSQL.
            # ----------------------------------------------------------

            self._store_incident(
                incident
            )

            return incident

    # ==================================================================
    # CORRELATE EVENTS
    # ==================================================================

    def correlate_events(
        self,
        events: List[SecurityEvent],
    ) -> List[CorrelatedIncident]:
        """
        Process multiple events.

        Returns all incidents generated during processing.
        """

        incidents: List[
            CorrelatedIncident
        ] = []

        for event in events:

            incident = self.add_event(
                event
            )

            if incident is not None:

                incidents.append(
                    incident
                )

        return incidents

    # ==================================================================
    # REDIS PUBLISH
    # ==================================================================

    def _publish_incident(
        self,
        incident: CorrelatedIncident,
    ):
        """
        Publish incident to Redis.
        """

        payload = {

            "type":
                "correlated_security_incident",

            "incident": {

                "incident_id":
                    incident.incident_id,

                "created_at":
                    incident.created_at,

                "risk_score":
                    incident.risk_score,

                "risk_level":
                    incident.risk_level,

                "event_ids":
                    incident.event_ids,

                "event_types":
                    incident.event_types,

                "reasons":
                    incident.reasons,

                "correlation_reasons":
                    incident.correlation_reasons,

                "target":
                    incident.primary_target,

                "ip":
                    incident.primary_ip,

                "process_name":
                    incident.primary_process,

                "pid":
                    incident.primary_pid,

                "events":
                    incident.events,
            },
        }

        # --------------------------------------------------------------
        # Redis unavailable.
        # --------------------------------------------------------------

        if self.redis_client is None:

            print(
                "[CORRELATION] "
                "Redis unavailable; "
                "incident kept locally."
            )

            return

        try:

            message = json.dumps(
                payload,
                default=str,
            )

            self.redis_client.publish(
                REDIS_ALERT_CHANNEL,
                message,
            )

            print(
                "[CORRELATION] "
                "Incident published to Redis."
            )

        except Exception as exc:

            print(
                "[CORRELATION] "
                "Redis publish failed:",
                exc,
            )

    # ==================================================================
    # POSTGRESQL STORAGE
    # ==================================================================

    def _store_incident(
        self,
        incident: CorrelatedIncident,
    ):
        """
        Store the correlated incident in PostgreSQL.

        The actual Sentinel model is:

            app.models.models.Incident
        """

        # --------------------------------------------------------------
        # Import database session.
        # --------------------------------------------------------------

        try:

            from app.core.db import SessionLocal

        except Exception as exc:

            print(
                "[CORRELATION] "
                "PostgreSQL session unavailable:",
                exc,
            )

            return

        # --------------------------------------------------------------
        # Import actual Incident model.
        # --------------------------------------------------------------

        try:

            from app.models.models import Incident

        except Exception as exc:

            print(
                "[CORRELATION] "
                "Incident model import failed:",
                exc,
            )

            return

        session = None

        try:

            session = SessionLocal()

            # ----------------------------------------------------------
            # Reasoning.
            # ----------------------------------------------------------

            reasoning_data = {

                "reasons":
                    incident.reasons,

                "correlation_reasons":
                    incident.correlation_reasons,
            }

            reasoning = json.dumps(
                reasoning_data,
                default=str,
            )

            # ----------------------------------------------------------
            # AI report field is used here to store structured incident
            # information.
            # ----------------------------------------------------------

            ai_report_data = {

                "incident_id":
                    incident.incident_id,

                "event_types":
                    incident.event_types,

                "event_ids":
                    incident.event_ids,

                "events":
                    incident.events,
            }

            ai_report = json.dumps(
                ai_report_data,
                default=str,
            )

            # ----------------------------------------------------------
            # Incident.target is NOT nullable in the current model.
            # ----------------------------------------------------------

            target = (
                incident.primary_target
                or incident.primary_ip
                or incident.primary_process
                or "multiple"
            )

            # ----------------------------------------------------------
            # Create database record.
            # ----------------------------------------------------------

            incident_record = Incident(

                incident_type=(
                    "correlated_security_incident"
                ),

                target=str(
                    target
                ),

                risk_score=float(
                    incident.risk_score
                ),

                risk_level=str(
                    incident.risk_level
                ),

                reasoning=reasoning,

                ai_report=ai_report,
            )

            session.add(
                incident_record
            )

            session.commit()

            print(
                "[CORRELATION] "
                "Incident stored in PostgreSQL."
            )

        except Exception as exc:

            # ----------------------------------------------------------
            # Rollback if database operation failed.
            # ----------------------------------------------------------

            if session is not None:

                try:

                    session.rollback()

                except Exception:

                    pass

            print(
                "[CORRELATION] "
                "PostgreSQL store failed:",
                exc,
            )

        finally:

            if session is not None:

                try:

                    session.close()

                except Exception:

                    pass

    # ==================================================================
    # STATUS
    # ==================================================================

    def status(self) -> Dict[str, Any]:
        """
        Return current engine status.
        """

        with self.lock:

            redis_connected = False

            if self.redis_client is not None:

                try:

                    self.redis_client.ping()

                    redis_connected = True

                except Exception:

                    redis_connected = False

            return {

                "event_count":
                    len(self.events),

                "recent_incidents":
                    len(
                        self.recent_incidents
                    ),

                "correlation_window_seconds":
                    self.correlation_window_seconds,

                "dedup_seconds":
                    self.dedup_seconds,

                "redis_connected":
                    redis_connected,
            }


# ======================================================================
# SELF TEST
# ======================================================================

def run_tests():
    """
    Test the complete correlation engine.

    Test flow:

        DNS
          |
          +--> IP 10.10.10.50
                    |
                    +--> NETWORK port 4444
                    |
                    +--> PID 12345
                              |
                              +--> PROCESS test_process.exe

    The second event should create a correlated incident.

    The third event should create another correlation unless it is
    suppressed by the duplicate fingerprint.
    """

    print("=" * 80)

    print(
        " SENTINEL - CORRELATION ENGINE TEST"
    )

    print("=" * 80)

    # ------------------------------------------------------------------
    # Create engine.
    # ------------------------------------------------------------------

    engine = CorrelationEngine()

    # ------------------------------------------------------------------
    # DNS event.
    # ------------------------------------------------------------------

    dns_event = SecurityEvent(

        event_type="dns",

        source="dns_monitor",

        target="suspicious-example.xyz",

        domain="suspicious-example.xyz",

        ip="10.10.10.50",

        risk_score=35,

        risk_level="moderate",

        reasons=[
            "Suspicious TLD",
        ],

        indicators=[
            "suspicious_tld",
        ],
    )

    # ------------------------------------------------------------------
    # Network event.
    # ------------------------------------------------------------------

    network_event = SecurityEvent(

        event_type="network",

        source="network_monitor",

        target="10.10.10.50:4444",

        ip="10.10.10.50",

        port=4444,

        pid=12345,

        process_name="test_process.exe",

        risk_score=60,

        risk_level="high",

        reasons=[
            "Suspicious remote port",
        ],

        indicators=[
            "suspicious_port",
        ],
    )

    # ------------------------------------------------------------------
    # Process event.
    # ------------------------------------------------------------------

    process_event = SecurityEvent(

        event_type="process",

        source="process_monitor",

        target="test_process.exe",

        pid=12345,

        process_name="test_process.exe",

        risk_score=50,

        risk_level="high",

        reasons=[
            "Suspicious process activity",
        ],

        indicators=[
            "suspicious_process",
        ],
    )

    # ------------------------------------------------------------------
    # DNS.
    # ------------------------------------------------------------------

    print()
    print(
        "[TEST] Sending DNS event..."
    )

    dns_result = engine.add_event(
        dns_event
    )

    print(
        "[TEST] DNS result:",
        dns_result,
    )

    # ------------------------------------------------------------------
    # Network.
    # ------------------------------------------------------------------

    print()
    print(
        "[TEST] Sending NETWORK event..."
    )

    network_result = engine.add_event(
        network_event
    )

    print(
        "[TEST] Network result:",
        network_result,
    )

    # ------------------------------------------------------------------
    # Process.
    # ------------------------------------------------------------------

    print()
    print(
        "[TEST] Sending PROCESS event..."
    )

    process_result = engine.add_event(
        process_event
    )

    print(
        "[TEST] Process result:",
        process_result,
    )

    # ------------------------------------------------------------------
    # Status.
    # ------------------------------------------------------------------

    print()
    print(
        "[TEST] Correlation engine status:"
    )

    print(
        engine.status()
    )

    # ------------------------------------------------------------------
    # Result.
    # ------------------------------------------------------------------

    print()
    print("=" * 80)

    if (
        network_result is not None
        or process_result is not None
    ):

        print(
            " CORRELATION ENGINE TEST PASSED"
        )

    else:

        print(
            " CORRELATION ENGINE TEST FAILED"
        )

    print("=" * 80)


# ======================================================================
# MAIN
# ======================================================================

if __name__ == "__main__":

    run_tests()