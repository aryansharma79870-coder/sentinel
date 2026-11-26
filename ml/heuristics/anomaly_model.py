"""
Sentinel behavioral anomaly detector.

Uses an Isolation Forest (unsupervised ML) to learn what "normal" network
activity looks like on this machine, then flags flows that don't fit that
pattern -- without needing hand-written rules for every attack type.

Features per flow (what the model actually looks at):
  - packet_count: how many packets in the flow
  - byte_count: total bytes transferred
  - unique_ports: how many distinct destination ports contacted
  - duration_seconds: how long the flow lasted
  - avg_packet_size: byte_count / packet_count

Isolation Forest works by randomly partitioning data -- anomalies are
"easier to isolate" (need fewer random splits to separate from the rest),
so they get a higher anomaly score. This is a genuinely different approach
from your rule-based checks: it catches NOVEL anomalies you didn't
specifically write a rule for.
"""

import numpy as np
from sklearn.ensemble import IsolationForest


FEATURE_NAMES = ["packet_count", "byte_count", "unique_ports", "duration_seconds", "avg_packet_size"]


class FlowAnomalyDetector:
    def __init__(self, contamination: float = 0.05):
        """
        contamination = the expected proportion of anomalous flows in your
        training data. 0.05 means "assume ~5% of historical traffic was
        unusual" -- a reasonable starting point; tune this against your
        own logged data once you have real traffic history.
        """
        self.model = IsolationForest(
            contamination=contamination,
            random_state=42,
            n_estimators=150,
        )
        self.is_fitted = False

    def fit(self, historical_flows: list[dict]):
        """Train on a baseline of known/normal historical flow data."""
        X = self._flows_to_matrix(historical_flows)
        self.model.fit(X)
        self.is_fitted = True

    def score_flow(self, flow: dict) -> dict:
        """
        Returns an anomaly verdict for a single new flow.
        decision_function: higher = more normal, lower/negative = more anomalous.
        """
        if not self.is_fitted:
            raise RuntimeError("Call .fit() with historical data before scoring.")

        X = self._flows_to_matrix([flow])
        raw_score = self.model.decision_function(X)[0]
        is_anomaly = self.model.predict(X)[0] == -1

        # Normalize raw_score (~ -0.5 to 0.5 typically) into a 0-100 risk score.
        # Cast to plain Python float explicitly -- numpy float64 looks identical
        # when printed but silently breaks FastAPI's JSON serialization later.
        risk_score = float(max(0.0, min(100.0, round((0.5 - raw_score) * 100, 1))))

        return {
            "is_anomaly": bool(is_anomaly),
            "raw_isolation_score": round(float(raw_score), 4),
            "risk_score": risk_score,
        }

    def _flows_to_matrix(self, flows: list[dict]) -> np.ndarray:
        return np.array([[f[name] for name in FEATURE_NAMES] for f in flows])


def _generate_synthetic_baseline(n=500, seed=1) -> list[dict]:
    """
    Generates plausible 'normal' home/office traffic for demo/testing purposes.
    Replace this with real logged flow data once your network monitor (Part 2)
    has been running for a while -- synthetic data is a placeholder to prove
    the pipeline works, NOT a substitute for training on your real traffic.
    """
    rng = np.random.default_rng(seed)
    flows = []
    for _ in range(n):
        packet_count = int(rng.normal(50, 15))
        byte_count = int(packet_count * rng.normal(800, 200))
        unique_ports = int(rng.integers(1, 4))
        duration = float(rng.normal(5, 2))
        packet_count = max(packet_count, 1)
        byte_count = max(byte_count, 1)
        duration = max(duration, 0.1)
        flows.append({
            "packet_count": packet_count,
            "byte_count": byte_count,
            "unique_ports": unique_ports,
            "duration_seconds": duration,
            "avg_packet_size": byte_count / packet_count,
        })
    return flows


if __name__ == "__main__":
    # --- Self-test: prove the model actually distinguishes normal from anomalous ---
    detector = FlowAnomalyDetector(contamination=0.05)
    baseline = _generate_synthetic_baseline(n=500)
    detector.fit(baseline)

    normal_flow = {
        "packet_count": 48, "byte_count": 38000, "unique_ports": 2,
        "duration_seconds": 4.8, "avg_packet_size": 38000 / 48,
    }
    exfil_like_flow = {
        "packet_count": 5000, "byte_count": 25_000_000, "unique_ports": 40,
        "duration_seconds": 3.0, "avg_packet_size": 25_000_000 / 5000,
    }

    print("Normal-looking flow  ->", detector.score_flow(normal_flow))
    print("Exfil-like flow      ->", detector.score_flow(exfil_like_flow))
