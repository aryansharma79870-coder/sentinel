"""
============================================================
SENTINEL - REAL EVENT INTEGRATION BRIDGE
============================================================

Purpose
-------

This file connects Sentinel's existing monitoring modules
to the unified SecurityEvent + CorrelationEngine system.

Existing detectors:

    DNS
        |
        v
    Network
        |
        v
    Process
        |
        v
    SECURITY EVENT BRIDGE
        |
        v
    SecurityEvent
        |
        v
    CorrelationEngine
        |
        +-------------------+
        |                   |
        v                   v
      Redis            PostgreSQL
        |
        v
    Dashboard

IMPORTANT
---------

This file does NOT replace the existing detection logic.

It only takes the results produced by the existing monitors
and converts suspicious results into SecurityEvent objects.

That means:

    dns_monitor.py
    network_monitor.py
    process_monitor.py

remain responsible for DETECTION.

This file is responsible for INTEGRATION.

============================================================
"""

# ============================================================
# STANDARD LIBRARY IMPORTS
# ============================================================

import time
import traceback
from datetime import datetime
from typing import Any, Dict, List, Optional, Set


# ============================================================
# SENTINEL IMPORTS
# ============================================================

from app.services.event_schema import (
    SecurityEvent,
    create_security_event,
)

from app.services.correlation_engine import (
    CorrelationEngine,
)

from app.services.dns_monitor import (
    get_dns_cache_domains,
    analyze_domain_with_threat_intelligence,
    build_alert_reasons,
)

from app.services.network_monitor import (
    get_network_connections,
    analyze_connection,
)

from app.services.process_monitor import (
    analyze_running_processes,
)


# ============================================================
# CONFIGURATION
# ============================================================

# How often the bridge takes a new snapshot of the machine.
#
# 5 seconds is a reasonable starting point:
#
#     DNS      -> Windows DNS cache
#     Network  -> active connections
#     Process  -> running processes
#
BRIDGE_INTERVAL = 5


# ------------------------------------------------------------
# EVENT DEDUPLICATION
# ------------------------------------------------------------
#
# The monitoring functions run repeatedly.
#
# Example:
#
#     PowerShell PID 3204
#
# could appear every 5 seconds.
#
# We do NOT want:
#
#     Event
#     Event
#     Event
#     Event
#     Event
#
# for exactly the same activity.
#
# Instead, we remember fingerprints and allow the same
# fingerprint to be submitted again only after this amount
# of time.
#
DEDUPE_SECONDS = 60


# ------------------------------------------------------------
# DNS RECHECK
# ------------------------------------------------------------
#
# DNS itself already has caching/freshness logic.
#
# We simply inspect the current Windows DNS cache every
# BRIDGE_INTERVAL seconds.
#
# ------------------------------------------------------------


# ============================================================
# REAL EVENT BRIDGE
# ============================================================

class SecurityEventBridge:
    """
    Connect Sentinel's real monitoring modules to the
    CorrelationEngine.

    Responsibilities:

        1. Read DNS detections.
        2. Read Network detections.
        3. Read Process detections.
        4. Convert suspicious results into SecurityEvent.
        5. Send events to CorrelationEngine.
        6. Prevent duplicate event flooding.
    """

    # --------------------------------------------------------
    # INITIALIZATION
    # --------------------------------------------------------

    def __init__(
        self,
        interval: int = BRIDGE_INTERVAL,
        dedupe_seconds: int = DEDUPE_SECONDS,
    ):
        """
        Create the bridge.

        Parameters
        ----------
        interval:
            Seconds between monitoring snapshots.

        dedupe_seconds:
            How long an identical event fingerprint should
            be suppressed.
        """

        self.interval = interval

        self.dedupe_seconds = (
            dedupe_seconds
        )

        # ----------------------------------------------------
        # Correlation engine
        # ----------------------------------------------------
        #
        # This is the existing engine that we already tested.
        #
        self.correlation_engine = (
            CorrelationEngine()
        )

        # ----------------------------------------------------
        # Event fingerprint cache
        # ----------------------------------------------------
        #
        # Format:
        #
        #     fingerprint -> last submission timestamp
        #
        self.seen_events: Dict[str, float] = {}

        # ----------------------------------------------------
        # Statistics
        # ----------------------------------------------------

        self.total_snapshots = 0

        self.dns_events = 0

        self.network_events = 0

        self.process_events = 0

        self.total_events = 0

        self.correlated_incidents = 0

        # ----------------------------------------------------
        # Stop flag
        # ----------------------------------------------------

        self.running = False

    # ========================================================
    # GENERAL HELPERS
    # ========================================================

    @staticmethod
    def _safe_string(
        value: Any,
        default: str = "",
    ) -> str:
        """
        Safely convert a value to a string.

        This prevents errors if a monitor returns:

            None
            integer
            unexpected object
        """

        if value is None:
            return default

        return str(value)

    # ========================================================
    # RISK HELPERS
    # ========================================================

    @staticmethod
    def _safe_score(
        value: Any,
    ) -> float:
        """
        Convert a detector score to a safe 0-100 float.
        """

        try:

            score = float(value)

        except (
            TypeError,
            ValueError,
        ):

            score = 0.0

        return max(
            0.0,
            min(
                100.0,
                score,
            ),
        )

    # ========================================================
    # LIST NORMALIZATION
    # ========================================================

    @staticmethod
    def _safe_list(
        value: Any,
    ) -> List[str]:
        """
        Convert different possible detector outputs
        into a clean list of strings.
        """

        if value is None:
            return []

        if isinstance(
            value,
            str,
        ):
            return [value]

        if isinstance(
            value,
            (list, tuple, set),
        ):

            result = []

            for item in value:

                if item is None:
                    continue

                result.append(
                    str(item)
                )

            return result

        return [
            str(value)
        ]

    # ========================================================
    # EVENT FINGERPRINT
    # ========================================================

    def _create_fingerprint(
        self,
        event: SecurityEvent,
    ) -> str:
        """
        Create a stable identifier for repeated observations.

        IMPORTANT:

        We intentionally do NOT use event.event_id.

        event_id is randomly generated for every event.

        Instead we use stable attributes such as:

            event type
            target
            IP
            port
            PID
            process name
            indicators

        This allows us to recognize the same activity during
        repeated monitoring cycles.
        """

        indicators = "|".join(
            sorted(
                event.indicators
            )
        )

        reasons = "|".join(
            sorted(
                event.reasons
            )
        )

        return "|".join(
            [
                self._safe_string(
                    event.event_type
                ).lower(),

                self._safe_string(
                    event.target
                ).lower(),

                self._safe_string(
                    event.domain
                ).lower(),

                self._safe_string(
                    event.ip
                ).lower(),

                self._safe_string(
                    event.port
                ),

                self._safe_string(
                    event.pid
                ),

                self._safe_string(
                    event.process_name
                ).lower(),

                indicators.lower(),

                reasons.lower(),
            ]
        )

    # ========================================================
    # DUPLICATE CHECK
    # ========================================================

    def _is_duplicate(
        self,
        event: SecurityEvent,
    ) -> bool:
        """
        Return True when the same event was recently submitted.
        """

        fingerprint = (
            self._create_fingerprint(
                event
            )
        )

        now = time.time()

        previous_time = (
            self.seen_events.get(
                fingerprint
            )
        )

        # ----------------------------------------------------
        # First time we have seen this event.
        # ----------------------------------------------------

        if previous_time is None:

            self.seen_events[
                fingerprint
            ] = now

            return False

        # ----------------------------------------------------
        # Same event happened recently.
        # ----------------------------------------------------

        if (
            now - previous_time
            < self.dedupe_seconds
        ):

            return True

        # ----------------------------------------------------
        # Dedupe window expired.
        #
        # Treat this as a fresh observation.
        # ----------------------------------------------------

        self.seen_events[
            fingerprint
        ] = now

        return False

    # ========================================================
    # CLEAN DEDUPLICATION CACHE
    # ========================================================

    def _cleanup_dedupe_cache(
        self,
    ):
        """
        Remove old fingerprints.

        This prevents the dictionary from growing forever
        during a long-running Sentinel session.
        """

        now = time.time()

        expired = []

        for fingerprint, timestamp in (
            self.seen_events.items()
        ):

            if (
                now - timestamp
                > self.dedupe_seconds * 2
            ):

                expired.append(
                    fingerprint
                )

        for fingerprint in expired:

            self.seen_events.pop(
                fingerprint,
                None,
            )

    # ========================================================
    # SUBMIT EVENT
    # ========================================================

    def submit_event(
        self,
        event: SecurityEvent,
    ) -> Optional[Any]:
        """
        Submit a SecurityEvent to the correlation engine.

        Flow:

            SecurityEvent
                  |
                  v
            duplicate check
                  |
             +----+----+
             |         |
            yes        no
             |         |
             v         v
           ignore   CorrelationEngine
                         |
                         v
                  correlated incident
        """

        # ----------------------------------------------------
        # Duplicate protection
        # ----------------------------------------------------

        if self._is_duplicate(
            event
        ):

            return None

        # ----------------------------------------------------
        # Display what is entering the correlation system.
        # ----------------------------------------------------

        print()

        print(
            "[EVENT BRIDGE] "
            f"{event.event_type.upper()} event detected"
        )

        print(
            f"  Target: {event.target}"
        )

        print(
            f"  Risk: {event.risk_score:.1f} "
            f"({event.risk_level.upper()})"
        )

        if event.ip:

            print(
                f"  IP: {event.ip}"
            )

        if event.port:

            print(
                f"  Port: {event.port}"
            )

        if event.pid:

            print(
                f"  PID: {event.pid}"
            )

        if event.process_name:

            print(
                f"  Process: "
                f"{event.process_name}"
            )

        # ----------------------------------------------------
        # Send event to correlation engine.
        # ----------------------------------------------------

        try:

            incident = (
                self.correlation_engine.add_event(
                    event
                )
            )

        except Exception as error:

            print(
                "[EVENT BRIDGE] "
                f"Correlation error: {error}"
            )

            traceback.print_exc()

            return None

        # ----------------------------------------------------
        # Statistics
        # ----------------------------------------------------

        self.total_events += 1

        if (
            incident is not None
        ):

            self.correlated_incidents += 1

            print()

            print(
                "[EVENT BRIDGE] "
                "CORRELATED INCIDENT CREATED"
            )

            print(
                f"  Risk: "
                f"{getattr(incident, 'risk_score', 0):.1f}"
            )

            print(
                f"  Level: "
                f"{getattr(incident, 'risk_level', 'unknown').upper()}"
            )

        return incident

    # ========================================================
    # DNS EVENT CREATION
    # ========================================================

    def create_dns_event(
        self,
        domain: str,
        analysis: Dict[str, Any],
    ) -> Optional[SecurityEvent]:
        """
        Convert the existing DNS analysis into a
        SecurityEvent.

        Existing DNS analysis provides:

            local
            threat_intelligence
            combined_score
            risk_level
            alert
        """

        if not isinstance(
            analysis,
            dict,
        ):

            return None

        # ----------------------------------------------------
        # Extract local analysis.
        # ----------------------------------------------------

        local_result = (
            analysis.get(
                "local",
                {}
            )
        )

        if not isinstance(
            local_result,
            dict,
        ):

            local_result = {}

        # ----------------------------------------------------
        # Extract VirusTotal analysis.
        # ----------------------------------------------------

        threat_result = (
            analysis.get(
                "threat_intelligence",
                {}
            )
        )

        if not isinstance(
            threat_result,
            dict,
        ):

            threat_result = {}

        # ----------------------------------------------------
        # Combined score.
        # ----------------------------------------------------

        score = self._safe_score(
            analysis.get(
                "combined_score",
                0,
            )
        )

        # ----------------------------------------------------
        # Alert decision.
        #
        # The DNS detector itself decides whether the domain
        # crossed its alert threshold.
        #
        # We also allow strong risk levels to enter the
        # correlation engine.
        # ----------------------------------------------------

        alert = bool(
            analysis.get(
                "alert",
                False,
            )
        )

        risk_level = (
            self._safe_string(
                analysis.get(
                    "risk_level",
                    "low",
                ),
                "low",
            ).lower()
        )

        should_forward = (
            alert
            or score >= 20
            or risk_level in {
                "moderate",
                "high",
                "critical",
            }
        )

        if not should_forward:

            return None

        # ----------------------------------------------------
        # Reasons
        # ----------------------------------------------------

        reasons = []

        try:

            reasons = (
                build_alert_reasons(
                    local_result,
                    threat_result,
                    analysis.get(
                        "process_correlation",
                        {},
                    ),
                )
            )

        except Exception:

            # Fallback if the DNS reason builder changes.
            reasons = []

        # ----------------------------------------------------
        # Add local indicators.
        # ----------------------------------------------------

        indicators = (
            self._safe_list(
                local_result.get(
                    "indicators",
                    [],
                )
            )
        )

        # ----------------------------------------------------
        # Add DNS-specific indicators.
        # ----------------------------------------------------

        typosquatting = (
            local_result.get(
                "typosquatting",
                [],
            )
        )

        if typosquatting:

            indicators.append(
                "Possible typosquatting"
            )

        impersonation = (
            local_result.get(
                "impersonation",
                [],
            )
        )

        if impersonation:

            indicators.append(
                "Possible brand impersonation"
            )

        # ----------------------------------------------------
        # VirusTotal information.
        # ----------------------------------------------------

        malicious = (
            threat_result.get(
                "malicious",
                0,
            )
        )

        suspicious = (
            threat_result.get(
                "suspicious",
                0,
            )
        )

        if malicious:

            indicators.append(
                f"VirusTotal malicious detections: "
                f"{malicious}"
            )

        if suspicious:

            indicators.append(
                f"VirusTotal suspicious detections: "
                f"{suspicious}"
            )

        # ----------------------------------------------------
        # If no detailed reason exists, create a generic one.
        # ----------------------------------------------------

        if not reasons:

            reasons = [
                f"DNS analysis score: {score:.1f}"
            ]

        # ----------------------------------------------------
        # Create SecurityEvent.
        # ----------------------------------------------------

        event = create_security_event(

            event_type="dns",

            source="dns_monitor",

            target=domain,

            domain=domain,

            risk_score=score,

            reasons=reasons,

            indicators=list(
                dict.fromkeys(
                    indicators
                )
            ),

            metadata={

                "local_score": (
                    local_result.get(
                        "score",
                        0,
                    )
                ),

                "trusted": (
                    local_result.get(
                        "trusted",
                        False,
                    )
                ),

                "virustotal_success": (
                    threat_result.get(
                        "success",
                        False,
                    )
                ),

                "virustotal_malicious": malicious,

                "virustotal_suspicious": suspicious,

                "virustotal_total_engines": (
                    threat_result.get(
                        "total_engines",
                        0,
                    )
                ),

                "virustotal_score": (
                    threat_result.get(
                        "sentinel_threat_score",
                        0,
                    )
                ),

                "dns_alert": alert,
            },
        )

        return event

    # ========================================================
    # PROCESS EVENT CREATION
    # ========================================================

    def create_process_event(
        self,
        process: Dict[str, Any],
    ) -> Optional[SecurityEvent]:
        """
        Convert one result from analyze_running_processes()
        into a SecurityEvent.

        Expected process structure:

            {
                "pid": ...,
                "name": ...,
                "exe": ...,
                "username": ...,
                "cmdline": ...,
                "indicators": [...],
                "risk_score": ...,
                "risk_level": ...
            }
        """

        if not isinstance(
            process,
            dict,
        ):

            return None

        # ----------------------------------------------------
        # Extract values.
        # ----------------------------------------------------

        pid = process.get(
            "pid"
        )

        name = (
            self._safe_string(
                process.get(
                    "name",
                    "unknown",
                ),
                "unknown",
            )
        )

        executable = (
            self._safe_string(
                process.get(
                    "exe",
                    "",
                )
            )
        )

        username = (
            self._safe_string(
                process.get(
                    "username",
                    "",
                )
            )
        )

        score = self._safe_score(
            process.get(
                "risk_score",
                0,
            )
        )

        risk_level = (
            self._safe_string(
                process.get(
                    "risk_level",
                    "low",
                ),
                "low",
            ).lower()
        )

        indicators = (
            self._safe_list(
                process.get(
                    "indicators",
                    [],
                )
            )
        )

        # ----------------------------------------------------
        # Only forward processes that have actual detection
        # indicators.
        #
        # A completely clean process:
        #
        #     indicators=[]
        #     risk_score=0
        #
        # does not need to enter the correlation engine.
        # ----------------------------------------------------

        if not indicators:

            return None

        # ----------------------------------------------------
        # A process with an indicator is useful to correlation
        # even when its individual score is low.
        #
        # Example:
        #
        # PowerShell = 10
        #
        # Network suspicious port = 30
        #
        # Together:
        #
        # process + network
        #
        # becomes meaningful correlation evidence.
        # ----------------------------------------------------

        reasons = list(
            indicators
        )

        # ----------------------------------------------------
        # Command line can be useful context.
        # ----------------------------------------------------

        cmdline = process.get(
            "cmdline",
            [],
        )

        if isinstance(
            cmdline,
            list,
        ):

            command_line_text = (
                " ".join(
                    str(item)
                    for item in cmdline
                )
            )

        else:

            command_line_text = (
                self._safe_string(
                    cmdline
                )
            )

        # ----------------------------------------------------
        # Create SecurityEvent.
        # ----------------------------------------------------

        event = create_security_event(

            event_type="process",

            source="process_monitor",

            target=name,

            pid=pid,

            process_name=name,

            user=username,

            risk_score=score,

            reasons=reasons,

            indicators=indicators,

            metadata={

                "executable": executable,

                "command_line": (
                    command_line_text
                ),

                "original_risk_level": (
                    risk_level
                ),
            },
        )

        return event

    # ========================================================
    # NETWORK EVENT CREATION
    # ========================================================

    def create_network_event(
        self,
        connection: Dict[str, Any],
        analysis: Dict[str, Any],
    ) -> Optional[SecurityEvent]:
        """
        Convert the existing network monitor output into
        a SecurityEvent.

        Connection structure:

            {
                "pid": ...,
                "process_name": ...,
                "local_ip": ...,
                "local_port": ...,
                "remote_ip": ...,
                "remote_port": ...,
                "status": ...
            }

        Analysis structure:

            {
                "indicators": [...],
                "risk_score": ...,
                "risk_level": ...
            }
        """

        if not isinstance(
            connection,
            dict,
        ):

            return None

        if not isinstance(
            analysis,
            dict,
        ):

            return None

        # ----------------------------------------------------
        # Extract risk.
        # ----------------------------------------------------

        score = self._safe_score(
            analysis.get(
                "risk_score",
                0,
            )
        )

        indicators = (
            self._safe_list(
                analysis.get(
                    "indicators",
                    [],
                )
            )
        )

        # ----------------------------------------------------
        # Do not send completely normal connections.
        # ----------------------------------------------------

        if (
            score <= 0
            and not indicators
        ):

            return None

        # ----------------------------------------------------
        # Extract network fields.
        # ----------------------------------------------------

        pid = connection.get(
            "pid"
        )

        process_name = (
            self._safe_string(
                connection.get(
                    "process_name",
                    "",
                )
            )
        )

        local_ip = (
            self._safe_string(
                connection.get(
                    "local_ip",
                    "",
                )
            )
        )

        local_port = (
            connection.get(
                "local_port"
            )
        )

        remote_ip = (
            self._safe_string(
                connection.get(
                    "remote_ip",
                    "",
                )
            )
        )

        remote_port = (
            connection.get(
                "remote_port"
            )
        )

        status = (
            self._safe_string(
                connection.get(
                    "status",
                    "",
                )
            )
        )

        # ----------------------------------------------------
        # If there is no remote endpoint, this is usually a
        # listening/local connection.
        #
        # The existing network analyzer decides whether it
        # should be considered suspicious.
        #
        # We trust that result.
        # ----------------------------------------------------

        target = ""

        if remote_ip:

            target = remote_ip

            if remote_port is not None:

                target = (
                    f"{remote_ip}:"
                    f"{remote_port}"
                )

        else:

            target = (
                f"{local_ip}:"
                f"{local_port}"
            )

        # ----------------------------------------------------
        # Reasons.
        # ----------------------------------------------------

        reasons = list(
            indicators
        )

        if not reasons:

            reasons = [
                f"Network risk score: "
                f"{score:.1f}"
            ]

        # ----------------------------------------------------
        # Create event.
        # ----------------------------------------------------

        event = create_security_event(

            event_type="network",

            source="network_monitor",

            target=target,

            ip=(
                remote_ip
                if remote_ip
                else local_ip
            ),

            port=(
                remote_port
                if remote_port is not None
                else local_port
            ),

            pid=pid,

            process_name=process_name,

            risk_score=score,

            reasons=reasons,

            indicators=indicators,

            metadata={

                "local_ip": local_ip,

                "local_port": local_port,

                "remote_ip": remote_ip,

                "remote_port": remote_port,

                "status": status,

            },
        )

        return event

    # ========================================================
    # DNS SNAPSHOT
    # ========================================================

    def process_dns_snapshot(
        self,
    ):
        """
        Read the current Windows DNS cache and send suspicious
        DNS observations into the correlation engine.
        """

        try:

            domains = (
                get_dns_cache_domains()
            )

        except Exception as error:

            print(
                "[EVENT BRIDGE] "
                f"DNS snapshot error: {error}"
            )

            return

        if not domains:

            return

        for domain in domains:

            try:

                domain = (
                    self._safe_string(
                        domain
                    ).strip()
                )

                if not domain:

                    continue

                # ------------------------------------------------
                # Existing DNS detector performs:
                #
                #     local heuristics
                #     VirusTotal
                #     combined scoring
                #     alert decision
                # ------------------------------------------------

                analysis = (
                    analyze_domain_with_threat_intelligence(
                        domain
                    )
                )

                event = (
                    self.create_dns_event(
                        domain,
                        analysis,
                    )
                )

                if event is None:

                    continue

                self.dns_events += 1

                self.submit_event(
                    event
                )

            except Exception as error:

                print(
                    "[EVENT BRIDGE] "
                    f"DNS domain error for "
                    f"{domain}: {error}"
                )

    # ========================================================
    # NETWORK SNAPSHOT
    # ========================================================

    def process_network_snapshot(
        self,
    ):
        """
        Read the current active network connections.

        The existing network analyzer determines which
        connections are suspicious.
        """

        try:

            connections = (
                get_network_connections()
            )

        except Exception as error:

            print(
                "[EVENT BRIDGE] "
                f"Network snapshot error: {error}"
            )

            return

        if not connections:

            return

        for connection in connections:

            try:

                analysis = (
                    analyze_connection(
                        connection
                    )
                )

                event = (
                    self.create_network_event(
                        connection,
                        analysis,
                    )
                )

                if event is None:

                    continue

                self.network_events += 1

                self.submit_event(
                    event
                )

            except Exception as error:

                print(
                    "[EVENT BRIDGE] "
                    "Network connection error: "
                    f"{error}"
                )

    # ========================================================
    # PROCESS SNAPSHOT
    # ========================================================

    def process_process_snapshot(
        self,
    ):
        """
        Read the currently analyzed processes.

        The existing process monitor determines suspicious
        command lines and suspicious executable locations.
        """

        try:

            processes = (
                analyze_running_processes()
            )

        except Exception as error:

            print(
                "[EVENT BRIDGE] "
                f"Process snapshot error: {error}"
            )

            return

        if not processes:

            return

        for process in processes:

            try:

                event = (
                    self.create_process_event(
                        process
                    )
                )

                if event is None:

                    continue

                self.process_events += 1

                self.submit_event(
                    event
                )

            except Exception as error:

                print(
                    "[EVENT BRIDGE] "
                    "Process error: "
                    f"{error}"
                )

    # ========================================================
    # ONE REAL MONITORING CYCLE
    # ========================================================

    def run_once(
        self,
    ):
        """
        Execute one complete real monitoring cycle.

        Order:

            1. DNS
            2. Network
            3. Process
            4. Cleanup

        The order matters less than the fact that all three
        event types enter the SAME correlation engine.

        This allows events observed during the same correlation
        window to be connected.
        """

        self.total_snapshots += 1

        print()

        print(
            "=" * 70
        )

        print(
            " SENTINEL REAL EVENT SNAPSHOT "
            f"#{self.total_snapshots}"
        )

        print(
            "=" * 70
        )

        # ----------------------------------------------------
        # DNS
        # ----------------------------------------------------

        self.process_dns_snapshot()

        # ----------------------------------------------------
        # NETWORK
        # ----------------------------------------------------

        self.process_network_snapshot()

        # ----------------------------------------------------
        # PROCESS
        # ----------------------------------------------------

        self.process_process_snapshot()

        # ----------------------------------------------------
        # Remove old fingerprints.
        # ----------------------------------------------------

        self._cleanup_dedupe_cache()

        # ----------------------------------------------------
        # Display status.
        # ----------------------------------------------------

        self.print_status()

    # ========================================================
    # CONTINUOUS MONITORING
    # ========================================================

    def run(
        self,
    ):
        """
        Continuously monitor the machine.

        Stop with:

            Ctrl + C
        """

        self.running = True

        print()

        print(
            "=" * 70
        )

        print(
            " SENTINEL REAL EVENT INTEGRATION "
        )

        print(
            "=" * 70
        )

        print(
            "DNS      -> SecurityEvent"
        )

        print(
            "Network  -> SecurityEvent"
        )

        print(
            "Process  -> SecurityEvent"
        )

        print(
            "SecurityEvent -> CorrelationEngine"
        )

        print(
            "CorrelationEngine -> Redis + PostgreSQL"
        )

        print()

        print(
            f"Snapshot interval: "
            f"{self.interval} seconds"
        )

        print(
            f"Event dedupe window: "
            f"{self.dedupe_seconds} seconds"
        )

        print()

        print(
            "Press Ctrl+C to stop."
        )

        print(
            "=" * 70
        )

        try:

            while self.running:

                cycle_start = time.time()

                try:

                    self.run_once()

                except Exception as error:

                    print()

                    print(
                        "[EVENT BRIDGE] "
                        "Snapshot failed:"
                    )

                    print(
                        f"  {error}"
                    )

                    traceback.print_exc()

                # ------------------------------------------------
                # Keep the configured interval approximately
                # constant even if a snapshot takes some time.
                # ------------------------------------------------

                elapsed = (
                    time.time()
                    - cycle_start
                )

                remaining = max(
                    0,
                    self.interval
                    - elapsed,
                )

                time.sleep(
                    remaining
                )

        except KeyboardInterrupt:

            print()

            print(
                "[EVENT BRIDGE] "
                "Monitoring stopped by user."
            )

        finally:

            self.running = False

            self.print_status()

    # ========================================================
    # STOP
    # ========================================================

    def stop(
        self,
    ):
        """
        Stop the continuous monitoring loop.
        """

        self.running = False

    # ========================================================
    # STATUS
    # ========================================================

    def print_status(
        self,
    ):
        """
        Display bridge statistics.
        """

        print()

        print(
            "[EVENT BRIDGE STATUS]"
        )

        print(
            f"  Snapshots: "
            f"{self.total_snapshots}"
        )

        print(
            f"  DNS events: "
            f"{self.dns_events}"
        )

        print(
            f"  Network events: "
            f"{self.network_events}"
        )

        print(
            f"  Process events: "
            f"{self.process_events}"
        )

        print(
            f"  Events submitted: "
            f"{self.total_events}"
        )

        print(
            f"  Correlated incidents: "
            f"{self.correlated_incidents}"
        )

        print(
            f"  Dedupe entries: "
            f"{len(self.seen_events)}"
        )

        # ----------------------------------------------------
        # Existing correlation engine status.
        # ----------------------------------------------------

        try:

            status = (
                self.correlation_engine.status()
            )

            print()

            print(
                "[CORRELATION ENGINE STATUS]"
            )

            print(
                f"  Event count: "
                f"{status.get('event_count', 0)}"
            )

            print(
                f"  Recent incidents: "
                f"{status.get('recent_incidents', 0)}"
            )

            print(
                f"  Correlation window: "
                f"{status.get('correlation_window_seconds', 0)}s"
            )

            print(
                f"  Dedup window: "
                f"{status.get('dedup_seconds', 0)}s"
            )

            print(
                f"  Redis connected: "
                f"{status.get('redis_connected', False)}"
            )

        except Exception as error:

            print(
                "[EVENT BRIDGE] "
                f"Could not read engine status: {error}"
            )


# ============================================================
# REAL EVENT INTEGRATION TEST
# ============================================================

def run_real_event_test():
    """
    Run ONE real snapshot.

    This is the safest way to test the integration before
    starting the infinite monitoring loop.

    It reads the actual:

        DNS cache
        Network connections
        Running processes

    on this machine.

    No fake security events are generated.
    """

    print()

    print(
        "=" * 70
    )

    print(
        " SENTINEL REAL EVENT INTEGRATION TEST "
    )

    print(
        "=" * 70
    )

    print(
        "Running one real monitoring snapshot..."
    )

    print()

    bridge = SecurityEventBridge(
        interval=BRIDGE_INTERVAL,
        dedupe_seconds=DEDUPE_SECONDS,
    )

    bridge.run_once()

    print()

    print(
        "=" * 70
    )

    print(
        " REAL EVENT INTEGRATION TEST COMPLETE "
    )

    print(
        "=" * 70
    )

    bridge.print_status()


# ============================================================
# CONTINUOUS REAL MONITOR
# ============================================================

def run_real_event_monitor():
    """
    Start continuous real-event integration.
    """

    bridge = SecurityEventBridge(
        interval=BRIDGE_INTERVAL,
        dedupe_seconds=DEDUPE_SECONDS,
    )

    bridge.run()


# ============================================================
# MAIN
# ============================================================

def main():
    """
    Command-line entry point.

    Menu:

        1 -> One real snapshot
        2 -> Continuous monitoring
        3 -> Exit
    """

    while True:

        print()

        print(
            "=" * 70
        )

        print(
            " SENTINEL - REAL EVENT INTEGRATION "
        )

        print(
            "=" * 70
        )

        print(
            "1. Run one real integration test"
        )

        print(
            "2. Start continuous real-event monitoring"
        )

        print(
            "3. Exit"
        )

        print()

        choice = input(
            "Choose option (1/2/3): "
        ).strip()

        # ----------------------------------------------------
        # OPTION 1
        # ----------------------------------------------------

        if choice == "1":

            run_real_event_test()

        # ----------------------------------------------------
        # OPTION 2
        # ----------------------------------------------------

        elif choice == "2":

            run_real_event_monitor()

        # ----------------------------------------------------
        # OPTION 3
        # ----------------------------------------------------

        elif choice == "3":

            print(
                "Exiting Sentinel event bridge."
            )

            break

        # ----------------------------------------------------
        # INVALID OPTION
        # ----------------------------------------------------

        else:

            print(
                "Invalid choice."
            )


# ============================================================
# SCRIPT ENTRY
# ============================================================

if __name__ == "__main__":

    main()