"""Tests for Classical ML (IsolationForest) and Deep Learning (PyTorch Autoencoder)."""

from __future__ import annotations

import numpy as np

from iamshield.analysis.anomaly import BehaviourModel
from iamshield.analysis.ml_dl import FEATURE_NAMES, HybridMLDLDetector
from iamshield.pipeline import baseline_end_for, load_deploys, load_events, run_analysis


def test_hybrid_ml_dl_detector_flags_outlier():
    rng = np.random.default_rng(42)
    n_features = len(FEATURE_NAMES)
    latent = rng.normal(loc=0.0, scale=1.0, size=(160, 4))
    proj = rng.normal(loc=0.0, scale=0.6, size=(4, n_features))
    X_train = (latent @ proj + rng.normal(0.0, 0.05, size=(160, n_features))).astype(np.float32)

    detector = HybridMLDLDetector(epochs=40).fit(X_train)
    assert detector.fitted is True
    assert detector.train_samples == 160
    assert detector.final_train_loss is not None
    assert detector.final_train_loss < 0.25

    normal_pt = np.zeros((1, n_features), dtype=np.float32)
    outlier_pt = np.full((1, n_features), 5.0, dtype=np.float32)
    scores = detector.score_batch(np.vstack([normal_pt, outlier_pt]))

    assert scores[0].ml_score < 0.5
    assert scores[0].dl_score < 0.5
    assert scores[1].ml_score > 0.52
    assert scores[1].dl_score > 0.75
    assert scores[1].dl_recon_error > scores[0].dl_recon_error
    assert scores[1].top_feature in FEATURE_NAMES


def test_behaviour_model_emits_ml_and_dl_signals(session):
    events = load_events(session)
    model = BehaviourModel(events, baseline_end_for(events), load_deploys(session))
    assert model.ml_dl.fitted is True

    scored = model.score_events()
    signal_names = {s["signal"] for ev in scored for s in ev.signals}
    assert "ml_isolation_forest" in signal_names
    assert "dl_autoencoder" in signal_names

    summary = model.ml_dl_summary()
    assert summary["fitted"] is True
    assert summary["ml_flagged"] > 0
    assert summary["dl_flagged"] > 0


def test_pipeline_persists_ml_dl_stats(session):
    run = run_analysis(session)
    ml_dl = (run.stats or {}).get("ml_dl", {})
    assert ml_dl.get("fitted") is True
    assert ml_dl.get("ml_model") == "IsolationForest(n_estimators=100)"
    assert "PyTorchAutoencoder" in ml_dl.get("dl_model", "")
    assert ml_dl.get("events_scored", 0) > 0
