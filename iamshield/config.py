"""Runtime configuration, read from the environment with working defaults.

Defaults are deliberately local and non-destructive: the app analyses the
replayed telemetry stored in its own SQLite database and executes remediation
against a shadow inventory. Point IAM_SHIELD_AWS_BACKEND at a real backend only
after wiring scoped credentials (see README).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    db_path: Path
    dataset_seed: int
    replay_days: int
    baseline_days: int
    # Detection sensitivity. Higher = fewer alerts, fewer false positives.
    anomaly_threshold: float = _env_float("IAM_SHIELD_ANOMALY_THRESHOLD", 0.62)
    over_grant_threshold: float = _env_float("IAM_SHIELD_OVERGRANT_THRESHOLD", 0.55)
    correlation_window_minutes: int = _env_int("IAM_SHIELD_CORRELATION_WINDOW", 25)
    change_point_threshold: float = _env_float("IAM_SHIELD_CHANGEPOINT_THRESHOLD", 4.0)
    # Remediation guard rails.
    auto_approve_low_risk: bool = _env_bool("IAM_SHIELD_AUTO_APPROVE_LOW_RISK", False)
    max_blast_radius: int = _env_int("IAM_SHIELD_MAX_BLAST_RADIUS", 25)
    max_actions_per_hour: int = _env_int("IAM_SHIELD_MAX_ACTIONS_PER_HOUR", 10)
    aws_backend: str = os.environ.get("IAM_SHIELD_AWS_BACKEND", "shadow")
    default_actor: str = os.environ.get("IAM_SHIELD_ACTOR", "soc-analyst@acme.example")


settings = Settings(
    db_path=Path(os.environ.get("IAM_SHIELD_DB", str(BASE_DIR.parent / "data" / "iam_shield.db"))),
    dataset_seed=_env_int("IAM_SHIELD_SEED", 20251130),
    replay_days=_env_int("IAM_SHIELD_REPLAY_DAYS", 14),
    baseline_days=_env_int("IAM_SHIELD_BASELINE_DAYS", 7),
)


def database_url() -> str:
    path = settings.db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{path}"
