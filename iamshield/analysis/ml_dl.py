"""Machine Learning (Isolation Forest) and Deep Learning (PyTorch Autoencoder)
anomaly detectors for IAM audit telemetry.

Both models are trained unsupervised on the baseline window (events prior to
``baseline_end``) using per-event behavioral and contextual features, then score
events on a calibrated [0.0, 1.0] anomaly scale.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

import numpy as np
import torch
import torch.nn as nn
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from ..permissions import action_sensitivity

FEATURE_NAMES = (
    "hour_sin",
    "hour_cos",
    "is_success",
    "mfa_used",
    "action_sensitivity",
    "resource_sensitivity",
    "is_privilege_action",
    "log_bytes_out",
    "source_ip_novelty",
    "action_novelty",
    "resource_novelty",
    "user_agent_novelty",
    "hour_rarity",
    "recent_fail_ratio",
)


def extract_event_features(
    event: dict,
    *,
    privilege_actions: set[str],
    source_ip_novel: float = 0.0,
    action_novel: float = 0.0,
    resource_novel: float = 0.0,
    user_agent_novel: float = 0.0,
    hour_rarity: float = 0.0,
    recent_fail_ratio: float = 0.0,
) -> np.ndarray:
    """Build a fixed-length numeric feature vector for a single audit event."""
    ts = event["ts"]
    angle = 2.0 * math.pi * (ts.hour / 24.0)
    action = (event.get("action") or "").lower()
    bytes_out = float(event.get("bytes_out") or 0.0)
    res_sens = float(event.get("resource_sensitivity") or 0.0) / 5.0

    return np.array(
        [
            math.sin(angle),
            math.cos(angle),
            1.0 if event.get("success", True) else 0.0,
            1.0 if event.get("mfa_used", False) else 0.0,
            float(action_sensitivity(action)),
            min(1.0, max(0.0, res_sens)),
            1.0 if action in privilege_actions else 0.0,
            math.log1p(max(0.0, bytes_out)),
            float(source_ip_novel),
            float(action_novel),
            float(resource_novel),
            float(user_agent_novel),
            float(hour_rarity),
            float(recent_fail_ratio),
        ],
        dtype=np.float32,
    )


class _EventAutoencoder(nn.Module):
    """Compact symmetric MLP autoencoder for tabular IAM event features."""

    def __init__(self, input_dim: int, latent_dim: int = 6) -> None:
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 16),
            nn.ReLU(),
            nn.Linear(16, latent_dim),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 16),
            nn.ReLU(),
            nn.Linear(16, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


@dataclass
class MLDLScore:
    ml_score: float
    dl_score: float
    dl_recon_error: float
    top_feature: str


class HybridMLDLDetector:
    """Combines scikit-learn IsolationForest (ML) and PyTorch Autoencoder (DL)."""

    def __init__(
        self,
        *,
        random_state: int = 42,
        contamination: float = 0.02,
        epochs: int = 35,
        lr: float = 1e-2,
    ) -> None:
        self.random_state = random_state
        self.contamination = contamination
        self.epochs = epochs
        self.lr = lr

        self.scaler = StandardScaler()
        self.iso_forest: IsolationForest | None = None
        self.autoencoder: _EventAutoencoder | None = None

        self._ml_p50: float = 0.0
        self._ml_p99: float = 1.0
        self._dl_p50: float = 0.0
        self._dl_p99: float = 1.0
        self.fitted: bool = False
        self.train_samples: int = 0
        self.final_train_loss: float | None = None

    def fit(self, X_train: np.ndarray) -> HybridMLDLDetector:
        """Fit scaler, IsolationForest, and PyTorch Autoencoder on baseline features."""
        if X_train.ndim != 2 or len(X_train) < 10:
            self.fitted = False
            self.train_samples = int(len(X_train)) if X_train.ndim == 2 else 0
            return self

        self.train_samples = int(len(X_train))
        X_scaled = self.scaler.fit_transform(X_train).astype(np.float32)

        # 1. Classical ML: Isolation Forest
        self.iso_forest = IsolationForest(
            n_estimators=100,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        self.iso_forest.fit(X_scaled)
        # decision_function: higher = more normal; negate so higher = more anomalous
        raw_ml = -self.iso_forest.decision_function(X_scaled)
        self._ml_p50 = float(np.percentile(raw_ml, 50))
        self._ml_p99 = float(np.percentile(raw_ml, 99))

        # 2. Deep Learning: PyTorch Autoencoder
        torch.manual_seed(self.random_state)
        input_dim = X_scaled.shape[1]
        self.autoencoder = _EventAutoencoder(input_dim=input_dim, latent_dim=6)
        optimizer = torch.optim.Adam(self.autoencoder.parameters(), lr=self.lr)
        criterion = nn.MSELoss()

        tensor_x = torch.from_numpy(X_scaled)
        self.autoencoder.train()
        loss_val = 0.0
        for _ in range(self.epochs):
            optimizer.zero_grad()
            recon = self.autoencoder(tensor_x)
            loss = criterion(recon, tensor_x)
            loss.backward()
            optimizer.step()
            loss_val = float(loss.item())
        self.final_train_loss = round(loss_val, 6)

        self.autoencoder.eval()
        with torch.no_grad():
            recon_train = self.autoencoder(tensor_x)
            train_mse = torch.mean((tensor_x - recon_train) ** 2, dim=1).numpy()
        self._dl_p50 = float(np.percentile(train_mse, 50))
        self._dl_p99 = float(np.percentile(train_mse, 99))

        self.fitted = True
        return self

    @staticmethod
    def _calibrate(value: float, p50: float, p99: float) -> float:
        """Map raw anomaly score into [0.0, 1.0] using baseline p50 and p99."""
        spread = max(p99 - p50, 1e-4)
        z = (value - p99) / spread
        # p99 -> 0.50, well below p99 -> <0.30, well above p99 -> ->1.0
        prob = 1.0 / (1.0 + math.exp(-1.5 * z))
        return round(min(1.0, max(0.0, prob)), 4)

    def score_batch(self, X: np.ndarray) -> list[MLDLScore]:
        """Score a batch of event feature vectors."""
        if not self.fitted or self.iso_forest is None or self.autoencoder is None or len(X) == 0:
            return [
                MLDLScore(ml_score=0.0, dl_score=0.0, dl_recon_error=0.0, top_feature="none")
                for _ in range(len(X))
            ]

        X_scaled = self.scaler.transform(X).astype(np.float32)
        raw_ml = -self.iso_forest.decision_function(X_scaled)

        tensor_x = torch.from_numpy(X_scaled)
        self.autoencoder.eval()
        with torch.no_grad():
            recon = self.autoencoder(tensor_x)
            sq_err = ((tensor_x - recon) ** 2).numpy()

        mse_per_row = sq_err.mean(axis=1)
        top_idx = sq_err.argmax(axis=1)

        results: list[MLDLScore] = []
        for idx in range(len(X)):
            ml_prob = self._calibrate(float(raw_ml[idx]), self._ml_p50, self._ml_p99)
            dl_err = float(mse_per_row[idx])
            dl_prob = self._calibrate(dl_err, self._dl_p50, self._dl_p99)
            feat = FEATURE_NAMES[int(top_idx[idx])]
            results.append(
                MLDLScore(
                    ml_score=ml_prob,
                    dl_score=dl_prob,
                    dl_recon_error=round(dl_err, 4),
                    top_feature=feat,
                )
            )
        return results

    def metadata(self) -> dict[str, Any]:
        return {
            "fitted": self.fitted,
            "train_samples": self.train_samples,
            "ml_model": "IsolationForest(n_estimators=100)",
            "dl_model": "PyTorchAutoencoder(14->16->6->16->14)",
            "dl_final_loss": self.final_train_loss,
            "dl_baseline_p99_mse": round(self._dl_p99, 4) if self.fitted else None,
        }
