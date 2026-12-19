"""Behavioural anomaly detection over the replayed IAM audit log.

The model is deliberately explainable: a per-principal seasonal baseline
(hour-of-day activity, action/resource/source vocabulary, failure rate) plus a
robust z-score on hourly volume. Every event is scored by additive evidence
(noisy-OR), and an alert is only raised when a cluster of scored events crosses
the sensitivity threshold. Change-point detection (step test) is used for
deploy-related shifts, which are reported as informational findings rather than
incidents.
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import numpy as np

from ..permissions import action_sensitivity
from .ml_dl import HybridMLDLDetector, MLDLScore, extract_event_features

# Signal contributions. Values are the weight of a signal when it fires; scores
# are combined with a noisy-OR so two strong signals cannot exceed 1.
SIGNAL_WEIGHTS = {
    "source_novelty": 0.60,
    "user_agent_novelty": 0.25,
    "action_novelty": 0.50,
    "resource_novelty": 0.40,
    "crown_jewel_access": 0.55,
    "off_hours": 0.22,
    "volume_spike": 0.50,
    "failure_burst": 0.45,
    "privilege_attempt": 0.50,
    "mfa_drop": 0.45,
    "ml_isolation_forest": 0.28,
    "dl_autoencoder": 0.30,
}

PRIVILEGE_ACTIONS = {
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:createaccesskey",
    "iam:updateloginprofile",
    "iam:updateassumerolepolicy",
    "secretsmanager:getsecretvalue",
    "secretsmanager:listsecrets",
    "iam:listusers",
    "sts:assumerole",
    "iam:passrole",
}


def resource_key(arn: str | None) -> str | None:
    """Normalise a resource ARN so rotating file names are not 'novel'."""
    if not arn:
        return None
    if ":s3:::" in arn:
        rest = arn.split(":::", 1)[1]
        bucket, _, key = rest.partition("/")
        first = key.split("/")[0] if key else ""
        return f"s3://{bucket}/{first}"
    return arn


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round((p / 100.0) * (len(ordered) - 1))))
    return ordered[index]


def median(values: list[float]) -> float:
    return statistics.median(values) if values else 0.0


def mad(values: list[float]) -> float:
    if not values:
        return 0.0
    med = statistics.median(values)
    return statistics.median([abs(v - med) for v in values])


def robust_z(value: float, base_median: float, base_mad: float) -> float:
    if base_mad > 0:
        return 0.6745 * (value - base_median) / base_mad
    # Degenerate MAD: fall back to a Poisson-style standard deviation so a
    # quiet principal with one extra event does not look infinite.
    sigma = math.sqrt(max(base_median, 1.0) + 1.0)
    return (value - base_median) / sigma


def noisy_or(contributions: list[float]) -> float:
    product = 1.0
    for contribution in contributions:
        product *= 1.0 - min(0.95, max(0.0, contribution))
    return round(1.0 - product, 4)


@dataclass
class EventScore:
    event_id: int
    ts: datetime
    principal_arn: str
    action: str
    resource_arn: str | None
    success: bool
    score: float
    signals: list[dict] = field(default_factory=list)

    def signal_types(self) -> set[str]:
        return {s["signal"] for s in self.signals}

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "ts": self.ts.isoformat(),
            "action": self.action,
            "resource_arn": self.resource_arn,
            "success": self.success,
            "score": self.score,
            "signals": self.signals,
        }


@dataclass
class BehaviourAlert:
    principal_arn: str
    principal_name: str
    start_ts: datetime
    end_ts: datetime
    score: float
    severity: str
    title: str
    summary: str
    signals: list[dict]
    event_ids: list[int]
    events: list[dict]
    kind: str = "behavior"
    informational: bool = False

    def to_dict(self) -> dict:
        return {
            "principal_arn": self.principal_arn,
            "principal_name": self.principal_name,
            "start_ts": self.start_ts.isoformat(),
            "end_ts": self.end_ts.isoformat(),
            "score": self.score,
            "severity": self.severity,
            "title": self.title,
            "summary": self.summary,
            "signals": self.signals,
            "event_ids": self.event_ids,
            "kind": self.kind,
            "informational": self.informational,
        }


@dataclass
class ChangePoint:
    principal_arn: str
    principal_name: str
    ts: datetime
    statistic: float
    before: float
    after: float
    deploy: dict | None
    detail: str

    def to_dict(self) -> dict:
        return {
            "principal_arn": self.principal_arn,
            "principal_name": self.principal_name,
            "ts": self.ts.isoformat(),
            "statistic": round(self.statistic, 3),
            "before": self.before,
            "after": self.after,
            "deploy": self.deploy,
            "detail": self.detail,
        }


@dataclass
class _Profile:
    principal_arn: str
    events: int
    hourly: list[int]
    actions: dict[str, int]
    resource_keys: set[str]
    ips: set[str]
    countries: set[str]
    asns: set[str]
    user_agents: set[str]
    hourly_buckets: list[float]
    volume_p95: float
    hour_mean: float
    hour_std: float
    fail_rate: float
    mfa_seen: bool


class BehaviourModel:
    def __init__(
        self,
        events: list[dict],
        baseline_end: datetime,
        deploy_events: list[dict] | None = None,
        enable_ml_dl: bool = True,
    ) -> None:
        self.events = events
        self.baseline_end = baseline_end
        self.deploys = deploy_events or []
        self.profiles = self._build_profiles()
        global_hours = [0] * 24
        for event in events:
            if event["ts"] < baseline_end:
                global_hours[event["ts"].hour] += 1
        total = sum(global_hours) or 1
        self.global_hour_share = [count / total for count in global_hours]
        self.bucket_counts = self._hour_buckets()
        self._last_ml_dl_scores: list[MLDLScore] = []
        self.ml_dl = HybridMLDLDetector()
        if enable_ml_dl:
            self._fit_ml_dl()

    def _event_feature_vector(self, event: dict, recent_fail_ratio: float = 0.0) -> np.ndarray:
        profile = self.profiles.get(event["principal_arn"])
        if profile is None:
            return extract_event_features(
                event,
                privilege_actions=PRIVILEGE_ACTIONS,
                recent_fail_ratio=recent_fail_ratio,
            )
        key = resource_key(event.get("resource_arn"))
        action = (event.get("action") or "").lower()
        total_hours = sum(profile.hourly) or 1
        hour_share = profile.hourly[event["ts"].hour] / total_hours
        return extract_event_features(
            event,
            privilege_actions=PRIVILEGE_ACTIONS,
            source_ip_novel=1.0 if (event.get("source_ip") and event["source_ip"] not in profile.ips) else 0.0,
            action_novel=1.0 if profile.actions.get(action, 0) == 0 else 0.0,
            resource_novel=1.0 if (key and key not in profile.resource_keys) else 0.0,
            user_agent_novel=1.0 if (event.get("user_agent") and event["user_agent"] not in profile.user_agents) else 0.0,
            hour_rarity=1.0 - hour_share,
            recent_fail_ratio=recent_fail_ratio,
        )

    def _fit_ml_dl(self) -> None:
        baseline_events = [e for e in self.events if e["ts"] < self.baseline_end]
        if len(baseline_events) < 10:
            return
        baseline_events.sort(key=lambda e: e["ts"])
        recent: dict[str, list[tuple[datetime, bool]]] = {}
        rows: list[np.ndarray] = []
        for event in baseline_events:
            principal = event["principal_arn"]
            window = recent.setdefault(principal, [])
            window.append((event["ts"], bool(event["success"])))
            cutoff = event["ts"] - timedelta(minutes=15)
            while window and window[0][0] < cutoff:
                window.pop(0)
            fail_ratio = sum(1 for _, ok in window if not ok) / len(window)
            rows.append(self._event_feature_vector(event, recent_fail_ratio=fail_ratio))
        self.ml_dl.fit(np.stack(rows))

    def ml_dl_summary(self) -> dict:
        summary = self.ml_dl.metadata()
        if self._last_ml_dl_scores:
            ml_vals = [s.ml_score for s in self._last_ml_dl_scores]
            dl_vals = [s.dl_score for s in self._last_ml_dl_scores]
            summary.update(
                {
                    "events_scored": len(self._last_ml_dl_scores),
                    "ml_flagged": sum(1 for v in ml_vals if v >= 0.52),
                    "dl_flagged": sum(1 for v in dl_vals if v >= 0.75),
                    "ml_max_score": round(max(ml_vals), 4),
                    "dl_max_score": round(max(dl_vals), 4),
                }
            )
        return summary

    # -- baseline ---------------------------------------------------------
    def _build_profiles(self) -> dict[str, _Profile]:
        grouped: dict[str, list[dict]] = {}
        for event in self.events:
            if event["ts"] < self.baseline_end:
                grouped.setdefault(event["principal_arn"], []).append(event)
        baseline_start = min(
            (e["ts"] for e in self.events if e["ts"] < self.baseline_end), default=None
        )
        baseline_start = (
            baseline_start.replace(minute=0, second=0, microsecond=0)
            if baseline_start
            else None
        )
        profiles: dict[str, _Profile] = {}
        for principal, events in grouped.items():
            hourly = [0] * 24
            actions: dict[str, int] = {}
            resource_keys: set[str] = set()
            ips: set[str] = set()
            countries: set[str] = set()
            asns: set[str] = set()
            user_agents: set[str] = set()
            buckets: dict[datetime, int] = {}
            failures = 0
            mfa_seen = False
            for event in events:
                hourly[event["ts"].hour] += 1
                action = event["action"].lower()
                actions[action] = actions.get(action, 0) + 1
                key = resource_key(event["resource_arn"])
                if key:
                    resource_keys.add(key)
                if event["source_ip"]:
                    ips.add(event["source_ip"])
                countries.add(event["country"])
                asns.add(event["asn"])
                if event["user_agent"]:
                    user_agents.add(event["user_agent"])
                bucket = event["ts"].replace(minute=0, second=0, microsecond=0)
                buckets[bucket] = buckets.get(bucket, 0) + 1
                if not event["success"]:
                    failures += 1
                mfa_seen = mfa_seen or bool(event["mfa_used"])
            active_counts = list(buckets.values())
            dense: list[float] = []
            if baseline_start is not None:
                cursor = baseline_start
                while cursor < self.baseline_end:
                    dense.append(float(buckets.get(cursor, 0)))
                    cursor += timedelta(hours=1)
            mean_hourly = sum(dense) / len(dense) if dense else 0.0
            std_hourly = statistics.pstdev(dense) if len(dense) > 1 else 0.0
            profiles[principal] = _Profile(
                principal_arn=principal,
                events=len(events),
                hourly=hourly,
                actions=actions,
                resource_keys=resource_keys,
                ips=ips,
                countries=countries,
                asns=asns,
                user_agents=user_agents,
                hourly_buckets=active_counts,
                volume_p95=percentile(active_counts, 95),
                hour_mean=mean_hourly,
                hour_std=std_hourly,
                fail_rate=failures / len(events) if events else 0.0,
                mfa_seen=mfa_seen,
            )
        return profiles

    def _hour_buckets(self) -> dict[str, dict[datetime, int]]:
        """Events per hour bucket across the whole replay, per principal."""
        counts: dict[str, dict[datetime, int]] = {}
        for event in self.events:
            bucket = event["ts"].replace(minute=0, second=0, microsecond=0)
            per_principal = counts.setdefault(event["principal_arn"], {})
            per_principal[bucket] = per_principal.get(bucket, 0) + 1
        return counts

    def _volume_check(self, event: dict) -> tuple[float, int, float]:
        """Compare the current hour against the busy-hour baseline (p95).

        Median/MAD over hourly buckets is degenerate for principals whose
        baseline hours are mostly empty; the p95 comparison asks the useful
        question instead: is this hour busier than the busiest normal hour?
        """
        profile = self.profiles.get(event["principal_arn"])
        if profile is None or not profile.hourly_buckets:
            return 0.0, 0, 0.0
        bucket = event["ts"].replace(minute=0, second=0, microsecond=0)
        count = self.bucket_counts.get(event["principal_arn"], {}).get(bucket, 0)
        p95 = profile.volume_p95
        z = (count - p95) / math.sqrt(max(p95, 1.0) + 1.0) if count else 0.0
        return z, count, p95

    # -- scoring ----------------------------------------------------------
    def score_events(self) -> list[EventScore]:
        scores: list[EventScore] = []
        recent: dict[str, list[tuple[datetime, bool]]] = {}
        eval_items: list[tuple[dict, list[tuple[datetime, bool]], float]] = []
        for event in sorted(self.events, key=lambda e: e["ts"]):
            if event["ts"] < self.baseline_end:
                continue
            principal = event["principal_arn"]
            window = recent.setdefault(principal, [])
            window.append((event["ts"], bool(event["success"])))
            cutoff = event["ts"] - timedelta(minutes=15)
            while window and window[0][0] < cutoff:
                window.pop(0)
            fail_ratio = sum(1 for _, ok in window if not ok) / len(window)
            eval_items.append((event, list(window), fail_ratio))

        if eval_items and self.ml_dl.fitted:
            X_eval = np.stack(
                [self._event_feature_vector(e, recent_fail_ratio=fr) for e, _, fr in eval_items]
            )
            mldl_scores = self.ml_dl.score_batch(X_eval)
        else:
            mldl_scores = [None] * len(eval_items)  # type: ignore[list-item]

        self._last_ml_dl_scores = [s for s in mldl_scores if s is not None]
        for (event, window, _), mldl_score in zip(eval_items, mldl_scores):
            scores.append(self._score_event(event, window, mldl_score=mldl_score))
        return scores

    def _score_event(
        self,
        event: dict,
        window: list[tuple[datetime, bool]],
        mldl_score: MLDLScore | None = None,
    ) -> EventScore:
        profile = self.profiles.get(event["principal_arn"])
        signals: list[dict] = []
        action = event["action"].lower()
        sensitivity = action_sensitivity(action)

        if profile is None or profile.events < 5:
            # No usable baseline: a new principal gets one conservative novelty
            # signal instead of a fabricated behavioural profile.
            contribution = 0.3 if sensitivity >= 0.4 else 0.15
            return EventScore(
                event_id=event["id"],
                ts=event["ts"],
                principal_arn=event["principal_arn"],
                action=event["action"],
                resource_arn=event["resource_arn"],
                success=event["success"],
                score=round(contribution, 4),
                signals=[
                    {
                        "signal": "no_baseline",
                        "contribution": contribution,
                        "detail": "principal has fewer than 5 baseline events",
                    }
                ],
            )

        # 1. Source novelty: country / ASN / IP the principal never used.
        new_country = event["country"] not in profile.countries
        new_asn = event["asn"] not in profile.asns
        new_ip = event["source_ip"] not in profile.ips
        if new_country or new_asn:
            contribution = SIGNAL_WEIGHTS["source_novelty"] if (new_country and new_asn) else 0.35
            signals.append(
                {
                    "signal": "source_novelty",
                    "contribution": contribution,
                    "detail": (
                        f"source {event['source_ip']} ({event['country']}, {event['asn']}) "
                        f"never seen in baseline (baseline: {', '.join(sorted(profile.countries))})"
                    ),
                }
            )
        elif new_ip:
            signals.append(
                {
                    "signal": "source_novelty",
                    "contribution": 0.15,
                    "detail": f"new IP {event['source_ip']} from a known country/ASN",
                }
            )

        # 2. User agent change (tooling switch or scripted access).
        if event["user_agent"] and event["user_agent"] not in profile.user_agents:
            signals.append(
                {
                    "signal": "user_agent_novelty",
                    "contribution": SIGNAL_WEIGHTS["user_agent_novelty"],
                    "detail": (
                        f"user agent '{event['user_agent']}' not used in baseline "
                        f"({', '.join(sorted(profile.user_agents))[:80]})"
                    ),
                }
            )

        # 3. Action novelty, weighted by how sensitive the action is.
        baseline_count = profile.actions.get(action, 0)
        if baseline_count == 0:
            contribution = SIGNAL_WEIGHTS["action_novelty"] * (0.7 + 0.6 * sensitivity)
            signals.append(
                {
                    "signal": "action_novelty",
                    "contribution": min(0.75, round(contribution, 3)),
                    "detail": f"{event['action']} never used by this principal in baseline",
                }
            )
        elif baseline_count <= 1 and sensitivity >= 0.6:
            signals.append(
                {
                    "signal": "action_novelty",
                    "contribution": 0.3,
                    "detail": f"{event['action']} used only {baseline_count}x in baseline",
                }
            )

        # 4. Resource novelty, including first access to a crown-jewel resource.
        key = resource_key(event["resource_arn"])
        if key and key not in profile.resource_keys:
            signals.append(
                {
                    "signal": "resource_novelty",
                    "contribution": SIGNAL_WEIGHTS["resource_novelty"],
                    "detail": f"first access to resource class {key}",
                }
            )
            if event.get("resource_sensitivity") == 5:
                signals.append(
                    {
                        "signal": "crown_jewel_access",
                        "contribution": round(SIGNAL_WEIGHTS["crown_jewel_access"] * 0.8, 3),
                        "detail": "first access to a crown-jewel resource (sensitivity 5)",
                    }
                )

        # 5. Off-hours activity relative to the principal's seasonal baseline.
        hour = event["ts"].hour
        if profile.hourly[hour] == 0:
            if self.global_hour_share[hour] < 0.02:
                contribution = SIGNAL_WEIGHTS["off_hours"]
                detail = f"activity at {hour:02d}:xx never seen for this principal and rare globally"
            else:
                contribution = 0.12
                detail = f"activity at {hour:02d}:xx outside this principal's active hours"
            signals.append(
                {"signal": "off_hours", "contribution": contribution, "detail": detail}
            )

        # 6. Volume spike against the busy-hour baseline.
        volume_z, bucket_count, p95 = self._volume_check(event)
        if bucket_count >= max(4.0, p95 * 1.5) and volume_z >= 2.5:
            contribution = min(0.5, 0.18 + 0.07 * min(volume_z, 6.5))
            signals.append(
                {
                    "signal": "volume_spike",
                    "contribution": round(contribution, 3),
                    "detail": (
                        f"{bucket_count} events in this hour vs normal busy hour p95="
                        f"{p95:.0f} (Poisson z={volume_z:.1f})"
                    ),
                }
            )

        # 7. Failure burst: repeated denials, especially on privileged APIs.
        failures = [ok for _, ok in window if not ok]
        if len(failures) >= 3:
            success_count = sum(1 for _, ok in window if ok)
            failure_ratio = 1 - (success_count / len(window))
            if failure_ratio >= max(0.5, profile.fail_rate * 2 + 0.2):
                signal = (
                    "privilege_attempt"
                    if (action in PRIVILEGE_ACTIONS or sensitivity >= 0.6)
                    else "failure_burst"
                )
                signals.append(
                    {
                        "signal": signal,
                        "contribution": SIGNAL_WEIGHTS[signal],
                        "detail": (
                            f"{len(failures)} failed calls in the last 15 minutes "
                            f"(baseline failure rate {profile.fail_rate:.0%}); "
                            f"latest {event['action']} -> {event['error_code'] or 'error'}"
                        ),
                    }
                )
        elif action in PRIVILEGE_ACTIONS and not event["success"]:
            signals.append(
                {
                    "signal": "privilege_attempt",
                    "contribution": 0.3,
                    "detail": f"denied privileged action {event['action']} ({event['error_code']})",
                }
            )

        # 8. MFA dropped where the baseline always used it.
        if profile.mfa_seen and not event["mfa_used"] and sensitivity >= 0.4:
            signals.append(
                {
                    "signal": "mfa_drop",
                    "contribution": SIGNAL_WEIGHTS["mfa_drop"],
                    "detail": f"{event['action']} used without MFA; baseline sessions use MFA",
                }
            )

        # 9. Classical ML (IsolationForest) & Deep Learning (PyTorch Autoencoder).
        if mldl_score is not None:
            if mldl_score.ml_score >= 0.52:
                signals.append(
                    {
                        "signal": "ml_isolation_forest",
                        "contribution": round(
                            SIGNAL_WEIGHTS["ml_isolation_forest"] * mldl_score.ml_score, 3
                        ),
                        "detail": (
                            f"IsolationForest ML anomaly score {mldl_score.ml_score:.2f} "
                            f"(top feature: {mldl_score.top_feature})"
                        ),
                    }
                )
            if mldl_score.dl_score >= 0.75:
                signals.append(
                    {
                        "signal": "dl_autoencoder",
                        "contribution": round(
                            SIGNAL_WEIGHTS["dl_autoencoder"] * mldl_score.dl_score, 3
                        ),
                        "detail": (
                            f"PyTorch Autoencoder DL score {mldl_score.dl_score:.2f} "
                            f"(recon MSE {mldl_score.dl_recon_error:.3f}, "
                            f"top feature: {mldl_score.top_feature})"
                        ),
                    }
                )

        score = noisy_or([s["contribution"] for s in signals])
        return EventScore(
            event_id=event["id"],
            ts=event["ts"],
            principal_arn=event["principal_arn"],
            action=event["action"],
            resource_arn=event["resource_arn"],
            success=event["success"],
            score=score,
            signals=signals,
        )

    # -- alerting ---------------------------------------------------------
    def detect_alerts(
        self,
        threshold: float = 0.62,
        cluster_gap_minutes: int = 20,
        min_event_score: float = 0.35,
    ) -> list[BehaviourAlert]:
        scores = [s for s in self.score_events() if s.score >= min_event_score]
        by_principal: dict[str, list[EventScore]] = {}
        for score in scores:
            by_principal.setdefault(score.principal_arn, []).append(score)

        alerts: list[BehaviourAlert] = []
        for principal, principal_scores in by_principal.items():
            principal_scores.sort(key=lambda s: s.ts)
            cluster: list[EventScore] = []
            for score in principal_scores:
                if cluster and score.ts - cluster[-1].ts > timedelta(minutes=cluster_gap_minutes):
                    alert = self._alert_from_cluster(principal, cluster, threshold)
                    if alert:
                        alerts.append(alert)
                    cluster = []
                cluster.append(score)
            if cluster:
                alert = self._alert_from_cluster(principal, cluster, threshold)
                if alert:
                    alerts.append(alert)
        alerts.sort(key=lambda a: (-a.score, a.start_ts))
        return alerts

    def _alert_from_cluster(
        self, principal: str, cluster: list[EventScore], threshold: float
    ) -> BehaviourAlert | None:
        if not cluster:
            return None
        top = max(cluster, key=lambda s: s.score)
        signal_types: set[str] = set()
        for score in cluster:
            signal_types |= score.signal_types()
        high_confidence = top.score >= threshold and len(signal_types) >= 2
        sustained = top.score >= threshold - 0.05 and len(cluster) >= 2 and len(signal_types) >= 3
        if not (high_confidence or sustained):
            return None
        score = min(1.0, top.score + 0.03 * (len(signal_types) - 2))
        severity = (
            "critical" if score >= 0.9 else "high" if score >= 0.8 else "medium" if score >= 0.68 else "low"
        )
        merged: dict[str, dict] = {}
        for event_score in cluster:
            for signal in event_score.signals:
                existing = merged.get(signal["signal"])
                if existing is None or signal["contribution"] > existing["contribution"]:
                    merged[signal["signal"]] = signal
        signals = sorted(merged.values(), key=lambda s: -s["contribution"])
        primary = signals[0]["signal"] if signals else "anomaly"
        ids = {s.event_id for s in cluster}
        events = [e for e in self.events if e["id"] in ids]
        actions = sorted({e["action"] for e in events})
        name = principal.split("/")[-1]
        summary = (
            f"{len(events)} anomalous events for {name} between "
            f"{cluster[0].ts:%Y-%m-%d %H:%M} and {cluster[-1].ts:%H:%M} UTC; "
            f"signals: {', '.join(s['signal'] for s in signals)}. "
            f"Actions: {', '.join(actions[:6])}."
        )
        return BehaviourAlert(
            principal_arn=principal,
            principal_name=name,
            start_ts=cluster[0].ts,
            end_ts=cluster[-1].ts,
            score=round(score, 4),
            severity=severity,
            title=f"Behavioural anomaly ({primary.replace('_', ' ')}) for {name}",
            summary=summary,
            signals=signals,
            event_ids=[s.event_id for s in cluster],
            events=[s.to_dict() for s in cluster],
        )

    # -- change points ----------------------------------------------------
    def detect_change_points(self, cusum_threshold: float = 4.0) -> list[ChangePoint]:
        """CUSUM step detection on 6-hour event counts, linked to deploys.

        Six-hour buckets are used because per-principal hourly counts are too
        sparse for a stable variance. Only shifts with a deploy or config change
        within three hours are reported: a sustained shift is what a deploy
        produces, while a short burst is an incident and belongs to the
        behavioural detector. This keeps the two detectors complementary and
        avoids double alerts.
        """
        if not self.events:
            return []
        bucket_hours = 6
        last_ts = max(e["ts"] for e in self.events)
        findings: list[ChangePoint] = []
        for principal, hourly in self.bucket_counts.items():
            profile = self.profiles.get(principal)
            if profile is None or profile.events < 20:
                continue

            def bucket_of(ts: datetime) -> datetime:
                hour = (ts.hour // bucket_hours) * bucket_hours
                return ts.replace(hour=hour, minute=0, second=0, microsecond=0)

            # Baseline 6h distribution.
            baseline_buckets: dict[datetime, int] = {}
            cursor = self.baseline_end.replace(minute=0, second=0, microsecond=0) - timedelta(days=7)
            while cursor < self.baseline_end:
                baseline_buckets[bucket_of(cursor)] = 0
                cursor += timedelta(hours=bucket_hours)
            for ts, count in hourly.items():
                key = bucket_of(ts)
                if key in baseline_buckets:
                    baseline_buckets[key] += count
            base_values = list(baseline_buckets.values())
            mean = sum(base_values) / len(base_values) if base_values else 0.0
            sigma = statistics.pstdev(base_values) if len(base_values) > 1 else 0.0
            if mean <= 0:
                continue
            sigma = sigma if sigma > 0.2 else max(1.0, mean * 0.8)

            cusum = 0.0
            cursor = self.baseline_end.replace(minute=0, second=0, microsecond=0)
            while cursor <= last_ts:
                key = bucket_of(cursor)
                count = sum(c for ts, c in hourly.items() if bucket_of(ts) == key)
                z = (count - mean) / sigma
                cusum = max(0.0, cusum + z - 0.5)
                if cusum > cusum_threshold:
                    deploy = self._nearest_deploy(key, window_minutes=180)
                    before_values = [
                        sum(c for ts, c in hourly.items() if bucket_of(ts) == key - timedelta(hours=6 * k))
                        for k in range(1, 4)
                    ]
                    after_values = [
                        sum(c for ts, c in hourly.items() if bucket_of(ts) == key + timedelta(hours=6 * k))
                        for k in range(0, 3)
                    ]
                    before_mean = sum(before_values) / len(before_values)
                    after_mean = sum(after_values) / len(after_values)
                    delta = after_mean - before_mean
                    strong_enough = abs(delta) >= max(3.0, 0.5 * abs(before_mean))
                    if deploy is not None and strong_enough:
                        name = principal.split("/")[-1]
                        findings.append(
                            ChangePoint(
                                principal_arn=principal,
                                principal_name=name,
                                ts=key,
                                statistic=round(cusum, 2),
                                before=round(before_mean, 2),
                                after=round(after_mean, 2),
                                deploy=deploy,
                                detail=(
                                    f"Event rate for {name} shifted from {before_mean:.1f} to "
                                    f"{after_mean:.1f} events per 6h around {key:%Y-%m-%d %H:%M} UTC, "
                                    f"within three hours of {deploy['service']} {deploy['version']} "
                                    f"({deploy['change_type']})"
                                ),
                            )
                        )
                        break
                    cusum = 0.0
                cursor += timedelta(hours=bucket_hours)
        findings.sort(key=lambda f: -f.statistic)
        return findings[:5]

    def _nearest_deploy(self, ts: datetime, window_minutes: int = 120) -> dict | None:
        best: tuple[float, dict] | None = None
        for deploy in self.deploys:
            delta = abs((deploy["ts"] - ts).total_seconds())
            if delta <= window_minutes * 60 and (best is None or delta < best[0]):
                best = (delta, deploy)
        return best[1] if best else None
