"""Dynamic risk scoring for principals and incidents.

The composite is an explicit weighted sum, not a learned black box, so the
dashboard can show every contribution:

    45% behaviour   latest behavioural anomaly score
    35% graph       best escalation path / crown-jewel reachability score
    20% over-grant  residual (unused) sensitive permission weight

Two amplifiers apply only when the evidence is present: an escalation path that
ends at an administrator, and reachability of a crown-jewel resource.
"""

from __future__ import annotations

from dataclasses import dataclass

WEIGHTS = {"behavior": 0.45, "graph": 0.35, "over_grant": 0.20}


@dataclass
class RiskBreakdown:
    score: float
    severity: str
    components: dict
    amplifiers: list[str]

    def to_dict(self) -> dict:
        return {
            "score": round(self.score, 1),
            "severity": self.severity,
            "components": {k: round(v, 4) for k, v in self.components.items()},
            "amplifiers": self.amplifiers,
            "weights": WEIGHTS,
        }


def severity_for(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def composite_risk(
    graph_risk: float,
    behavior_risk: float,
    over_grant_risk: float,
    escalation_to_admin: bool = False,
    crown_jewel_access: bool = False,
) -> RiskBreakdown:
    components = {
        "behavior": max(0.0, min(1.0, behavior_risk)),
        "graph": max(0.0, min(1.0, graph_risk)),
        "over_grant": max(0.0, min(1.0, over_grant_risk)),
    }
    base = sum(WEIGHTS[key] * value for key, value in components.items()) * 100
    amplifiers: list[str] = []
    bonus = 0.0
    if escalation_to_admin and components["graph"] > 0:
        bonus += 12.0
        amplifiers.append("escalation path reaches an administrator (+12)")
    if crown_jewel_access:
        bonus += 6.0
        amplifiers.append("crown-jewel resource reachable (+6)")
    score = min(100.0, base + bonus)
    return RiskBreakdown(
        score=round(score, 1),
        severity=severity_for(score),
        components=components,
        amplifiers=amplifiers,
    )
