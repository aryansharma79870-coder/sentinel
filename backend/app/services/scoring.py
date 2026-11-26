"""Signal ledger shared by every Sentinel analyzer.

Each analyzer reports *signals*: one concrete observation, how many risk points
it is worth, which category it belongs to, and a plain-language sentence. The
ledger turns signals into a 0-100 score and a level, applies per-category caps
so one noisy category cannot dominate, and keeps the full breakdown so the
dashboard can show exactly why a score is what it is.

This module is pure (no app imports) so the endpoint agent can reuse it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Same thresholds the project has always used.
LEVELS = ((80.0, "critical"), (55.0, "high"), (25.0, "moderate"), (0.0, "low"))


def level_for(score: float) -> str:
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return "low"


@dataclass
class Signal:
    id: str
    category: str
    points: float
    text: str
    # "info" signals are recorded but never add risk (points are forced to 0).
    kind: str = "risk"
    detail: dict | None = None

    def as_dict(self) -> dict:
        d = {
            "id": self.id,
            "category": self.category,
            "points": round(self.points, 1),
            "text": self.text,
            "kind": self.kind,
        }
        if self.detail:
            d["detail"] = self.detail
        return d


@dataclass
class Ledger:
    """Collects signals and computes a bounded score."""

    caps: dict = field(default_factory=dict)      # category -> max points
    signals: list = field(default_factory=list)
    floor: float = 0.0                            # hard minimum (e.g. known malware)
    floor_reason: str | None = None
    scales: dict = field(default_factory=dict)    # category -> multiplier (mitigation)

    def add(self, id: str, category: str, points: float, text: str, *,
            kind: str = "risk", detail: dict | None = None) -> None:
        if kind == "info":
            points = 0.0
        # Never record the same signal twice.
        if any(s.id == id for s in self.signals):
            return
        self.signals.append(Signal(id, category, float(points), text, kind, detail))

    def info(self, id: str, category: str, text: str, detail: dict | None = None) -> None:
        self.add(id, category, 0.0, text, kind="info", detail=detail)

    def force_min(self, score: float, reason: str) -> None:
        if score > self.floor:
            self.floor = score
            self.floor_reason = reason

    # -- results -----------------------------------------------------------
    def category_totals(self) -> dict:
        totals: dict = {}
        for s in self.signals:
            if s.points > 0:
                totals[s.category] = totals.get(s.category, 0.0) + s.points
        capped = {c: min(v, self.caps.get(c, v)) for c, v in totals.items()}
        return {c: v * self.scales.get(c, 1.0) for c, v in capped.items()}

    def scale(self, categories, factor: float) -> None:
        """Reduce the weight of categories (e.g. a verified publisher signature)."""
        for c in categories:
            self.scales[c] = min(self.scales.get(c, 1.0), factor)

    def score(self) -> float:
        total = sum(self.category_totals().values())
        return round(min(100.0, max(total, self.floor)), 1)

    def level(self) -> str:
        return level_for(self.score())

    def ordered(self) -> list:
        """Risk signals first (largest first), then informational ones."""
        risk = sorted((s for s in self.signals if s.points > 0), key=lambda s: -s.points)
        info = [s for s in self.signals if s.points <= 0]
        return risk + info

    def breakdown(self) -> list:
        out = []
        for s in self.ordered():
            d = s.as_dict()
            factor = self.scales.get(s.category, 1.0)
            if s.points > 0 and factor < 1.0:
                # Show the points that actually count after mitigation.
                d["raw_points"] = d["points"]
                d["points"] = round(s.points * factor, 1)
                d["mitigated"] = True
            out.append(d)
        return out

    def reasoning(self, empty: str = "no known indicators found") -> str:
        parts = [s.text for s in self.ordered() if s.points > 0]
        if self.floor_reason and self.floor_reason not in parts:
            parts.insert(0, self.floor_reason)
        return "; ".join(parts) if parts else empty

    def result(self, empty: str = "no known indicators found") -> dict:
        score = self.score()
        return {
            "score": score,
            "level": level_for(score),
            "reasoning": self.reasoning(empty),
            "signals": self.breakdown(),
            "categories": {k: round(v, 1) for k, v in self.category_totals().items()},
        }
