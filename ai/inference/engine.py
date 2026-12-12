"""Unified inference layer (ML + DL) with lazy, cached, CPU-only loading.

Contract with the rest of the platform:
* predictions are *advisory*: they return label + confidence + model version,
* every method degrades to ``available=False`` (never an exception) if a model
  file or dependency is missing - the platform must keep working without ML/DL,
* nothing here ever sets a finding to "confirmed". The validation engine owns
  that decision; ML/DL only triage, prioritise and explain.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from backend.app.core.config import get_settings
from backend.app.core.logging_config import get_logger
from ai.ml.features import (
    FEATURE_NAMES_HTTP,
    FEATURE_NAMES_VULN,
    extract_http_features,
    extract_vulnerability_features,
)

logger = get_logger(__name__)


@dataclass
class Prediction:
    task: str
    label: str
    confidence: float
    probabilities: dict[str, float] = field(default_factory=dict)
    model: str = ""
    model_version: str = ""
    available: bool = True
    note: str | None = None
    features_used: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task": self.task,
            "label": self.label,
            "confidence": round(self.confidence, 4),
            "probabilities": {k: round(v, 4) for k, v in self.probabilities.items()},
            "model": self.model,
            "model_version": self.model_version,
            "available": self.available,
            "note": self.note,
        }


class InferenceEngine:
    """Lazy singleton-style loader; one instance per process."""

    def __init__(self, models_dir: str | Path | None = None) -> None:
        settings = get_settings()
        self.models_dir = Path(models_dir or settings.path(settings.ml_models_dir))
        self._lock = threading.Lock()
        self._cache: dict[str, Any] = {}
        self._status_cache: dict[str, dict] | None = None

    # ------------------------------------------------------------------ loading
    def _load_sklearn(self, name: str):
        key = f"sk:{name}"
        if key in self._cache:
            return self._cache[key]
        with self._lock:
            if key in self._cache:
                return self._cache[key]
            directory = self.models_dir / name
            model_path = directory / "model.joblib"
            meta_path = directory / "metadata.json"
            if not model_path.exists() or not meta_path.exists():
                self._cache[key] = None
                return None
            try:
                import joblib

                model = joblib.load(model_path)
                metadata = json.loads(meta_path.read_text(encoding="utf-8"))
                self._cache[key] = (model, metadata)
            except Exception as exc:  # noqa: BLE001
                logger.warning("failed to load model %s: %s", name, exc)
                self._cache[key] = None
        return self._cache[key]

    def _load_onnx(self, relative: str, metadata_file: str):
        key = f"onnx:{relative}"
        if key in self._cache:
            return self._cache[key]
        with self._lock:
            if key in self._cache:
                return self._cache[key]
            path = self.models_dir / "deep_learning" / relative
            meta_path = self.models_dir / "deep_learning" / metadata_file
            if not path.exists() or not meta_path.exists():
                self._cache[key] = None
                return None
            try:
                from ai.deep_learning.models import OnnxRunner

                runner = OnnxRunner(path)
                if not runner.load():
                    self._cache[key] = None
                    return None
                metadata = json.loads(meta_path.read_text(encoding="utf-8"))
                self._cache[key] = (runner, metadata)
            except Exception as exc:  # noqa: BLE001
                logger.warning("failed to load onnx model %s: %s", relative, exc)
                self._cache[key] = None
        return self._cache[key]

    # ------------------------------------------------------------------ status
    def status(self, refresh: bool = False) -> dict[str, Any]:
        if self._status_cache is not None and not refresh:
            return self._status_cache
        models: dict[str, Any] = {}
        for name, task in (
            ("vulnerability_triage", "vulnerability triage"),
            ("http_traffic", "suspicious request detection"),
            ("error_patterns", "error classification"),
        ):
            loaded = self._load_sklearn(name)
            meta = loaded[1] if loaded else None
            models[name] = {
                "available": loaded is not None,
                "task": task,
                "version": meta.get("version") if meta else None,
                "metrics": (meta or {}).get("metrics", {}),
                "dataset": (meta or {}).get("dataset"),
                "framework": (meta or {}).get("estimator"),
            }
        for rel, meta_file, task in (
            ("autoencoder.int8.onnx", "autoencoder.metadata.json", "http anomaly detection"),
            ("behavior_lstm.onnx", "behavior_lstm.metadata.json", "behaviour sequence classification"),
            ("error_net.onnx", "error_net.metadata.json", "error signature classification"),
        ):
            resolved = rel
            if not (self.models_dir / "deep_learning" / resolved).exists() and rel.endswith(".int8.onnx"):
                resolved = rel.replace(".int8", "")
            loaded = self._load_onnx(resolved, meta_file)
            meta = loaded[1] if loaded else None
            models[meta_file.replace(".metadata.json", "")] = {
                "available": loaded is not None,
                "task": task,
                "version": (meta or {}).get("trained_at"),
                "metrics": (meta or {}).get("metrics", {}),
                "dataset": (meta or {}).get("dataset"),
                "framework": "onnxruntime",
            }
        status = {
            "ml_enabled": get_settings().ai_enabled,
            "models": models,
            "available_count": sum(1 for m in models.values() if m["available"]),
            "total_count": len(models),
            "synthetic_baselines": True,
        }
        self._status_cache = status
        return status

    # ------------------------------------------------------------------ ML inference
    def predict_vulnerability(self, features: dict[str, float]) -> Prediction:
        loaded = self._load_sklearn("vulnerability_triage")
        if not loaded:
            return Prediction("vulnerability_triage", "unavailable", 0.0, available=False, note="model file missing")
        model, metadata = loaded
        try:
            vector = np.asarray([[features[name] for name in metadata["features"]]], dtype=np.float32)
            probabilities = model.predict_proba(vector)[0]
            classes = metadata["classes"]
            best = int(np.argmax(probabilities))
            return Prediction(
                task="vulnerability_triage",
                label=classes[best],
                confidence=float(probabilities[best]),
                probabilities={str(c): float(p) for c, p in zip(classes, probabilities, strict=False)},
                model=metadata.get("name", "vulnerability_triage"),
                model_version=str(metadata.get("version", "")),
                note=metadata.get("dataset_kind", "synthetic"),
                features_used=features,
            )
        except Exception as exc:  # noqa: BLE001
            return Prediction("vulnerability_triage", "error", 0.0, available=True, note=str(exc)[:200])

    def predict_http(self, features: dict[str, float]) -> Prediction:
        loaded = self._load_sklearn("http_traffic")
        if not loaded:
            return Prediction("http_traffic", "unavailable", 0.0, available=False, note="model file missing")
        model, metadata = loaded
        try:
            vector = np.asarray([[features[name] for name in metadata["features"]]], dtype=np.float32)
            probabilities = model.predict_proba(vector)[0]
            classes = metadata["classes"]
            best = int(np.argmax(probabilities))
            return Prediction(
                task="http_traffic",
                label=classes[best],
                confidence=float(probabilities[best]),
                probabilities={str(c): float(p) for c, p in zip(classes, probabilities, strict=False)},
                model=metadata.get("name", "http_traffic"),
                model_version=str(metadata.get("version", "")),
                note=metadata.get("dataset_kind", "synthetic"),
            )
        except Exception as exc:  # noqa: BLE001
            return Prediction("http_traffic", "error", 0.0, available=True, note=str(exc)[:200])

    def classify_errors(self, features: dict[str, float]) -> Prediction:
        loaded = self._load_sklearn("error_patterns")
        if not loaded:
            return Prediction("error_patterns", "unavailable", 0.0, available=False, note="model file missing")
        model, metadata = loaded
        try:
            vector = np.asarray([[features[name] for name in metadata["features"]]], dtype=np.float32)
            probabilities = model.predict_proba(vector)[0]
            classes = metadata["classes"]
            best = int(np.argmax(probabilities))
            return Prediction(
                task="error_patterns",
                label=str(classes[best]),
                confidence=float(probabilities[best]),
                probabilities={str(c): float(p) for c, p in zip(classes, probabilities, strict=False)},
                model=metadata.get("name", "error_patterns"),
                model_version=str(metadata.get("version", "")),
            )
        except Exception as exc:  # noqa: BLE001
            return Prediction("error_patterns", "error", 0.0, available=True, note=str(exc)[:200])

    # ------------------------------------------------------------------ DL inference
    def detect_anomaly(self, feature_rows: list[dict[str, float]]) -> Prediction:
        loaded = self._load_onnx("autoencoder.int8.onnx", "autoencoder.metadata.json")
        if not loaded:
            loaded = self._load_onnx("autoencoder.onnx", "autoencoder.metadata.json")
        if not loaded:
            return Prediction("anomaly", "unavailable", 0.0, available=False, note="onnx model missing")
        runner, metadata = loaded
        try:
            features = metadata["features"]
            mean = np.asarray(metadata["scaler"]["mean"], dtype=np.float32)
            std = np.asarray(metadata["scaler"]["std"], dtype=np.float32)
            matrix = np.asarray([[row[name] for name in features] for row in feature_rows], dtype=np.float32)
            if matrix.size == 0:
                return Prediction("anomaly", "unavailable", 0.0, available=False, note="no feature rows")
            normalised = (matrix - mean) / std
            errors = []
            for row in normalised:
                reconstruction = runner.run(row.reshape(1, -1))
                errors.append(float(((reconstruction - row.reshape(1, -1)) ** 2).mean()))
            scores = np.asarray(errors)
            worst = int(np.argmax(scores))
            threshold = float(metadata["threshold"])
            anomalous = float(scores[worst]) > threshold * 3  # conservative: 3x the p95 calibration
            return Prediction(
                task="anomaly",
                label="anomalous" if anomalous else "normal",
                confidence=float(min(0.99, abs(float(scores[worst]) - threshold) / (threshold * 6 + 1e-9))),
                probabilities={"anomaly_score": float(scores[worst]), "threshold_p95": threshold},
                model=metadata.get("name", "http_anomaly_autoencoder"),
                model_version=str(metadata.get("trained_at", "")),
                note="advisory only; synthetic baseline " + str(metadata.get("metrics", {}).get("benign_false_positive_rate")),
            )
        except Exception as exc:  # noqa: BLE001
            return Prediction("anomaly", "error", 0.0, available=True, note=str(exc)[:200])

    def behaviour_sequence(self, feature_rows: list[dict[str, float]]) -> Prediction:
        loaded = self._load_onnx("behavior_lstm.onnx", "behavior_lstm.metadata.json")
        if not loaded:
            return Prediction("behaviour", "unavailable", 0.0, available=False, note="onnx model missing")
        runner, metadata = loaded
        try:
            features = metadata["features"]
            window = int(metadata["window"])
            mean = np.asarray(metadata["scaler"]["mean"], dtype=np.float32)
            std = np.asarray(metadata["scaler"]["std"], dtype=np.float32)
            rows = feature_rows[-window:]
            if len(rows) < 2:
                return Prediction("behaviour", "unavailable", 0.0, available=False, note="sequence too short")
            while len(rows) < window:
                rows.append(rows[-1])
            matrix = np.asarray([[row[name] for name in features] for row in rows], dtype=np.float32)
            normalised = ((matrix - mean) / std)[None, :, :]
            logits = runner.run(normalised)[0]
            probabilities = np.exp(logits - logits.max()) / np.exp(logits - logits.max()).sum()
            classes = metadata.get("classes", ["benign", "suspicious"])
            best = int(np.argmax(probabilities))
            return Prediction(
                task="behaviour",
                label=classes[best],
                confidence=float(probabilities[best]),
                probabilities={str(c): float(p) for c, p in zip(classes, probabilities, strict=False)},
                model=metadata.get("name", "behavior_lstm"),
                model_version=str(metadata.get("trained_at", "")),
            )
        except Exception as exc:  # noqa: BLE001
            return Prediction("behaviour", "error", 0.0, available=True, note=str(exc)[:200])

    def classify_error_signature(self, features: dict[str, float]) -> Prediction:
        loaded = self._load_onnx("error_net.onnx", "error_net.metadata.json")
        if not loaded:
            return Prediction("error_signature", "unavailable", 0.0, available=False, note="onnx model missing")
        runner, metadata = loaded
        try:
            feature_cols = metadata["features"]
            mean = np.asarray(metadata["scaler"]["mean"], dtype=np.float32)
            std = np.asarray(metadata["scaler"]["std"], dtype=np.float32)
            matrix = np.asarray([[features.get(name, 0.0) for name in feature_cols]], dtype=np.float32)
            normalised = (matrix - mean) / std
            logits = runner.run(normalised)[0]
            probabilities = np.exp(logits - logits.max()) / np.exp(logits - logits.max()).sum()
            classes = metadata["classes"]
            best = int(np.argmax(probabilities))
            return Prediction(
                task="error_signature",
                label=str(classes[best]),
                confidence=float(probabilities[best]),
                probabilities={str(c): float(p) for c, p in zip(classes, probabilities, strict=False)},
                model=metadata.get("name", "error_signature_net"),
                model_version=str(metadata.get("trained_at", "")),
            )
        except Exception as exc:  # noqa: BLE001
            return Prediction("error_signature", "error", 0.0, available=True, note=str(exc)[:200])

    # ------------------------------------------------------------------ convenience
    def score_response(self, **kwargs: Any) -> dict[str, Prediction]:
        """Extract features from a response and run the relevant heads."""
        vuln_features = extract_vulnerability_features(**kwargs)
        error_features = {
            "error_keyword_count": vuln_features["error_keyword_count"],
            "sql_signature": 1.0 if "sql" in (kwargs.get("body") or "").lower() else 0.0,
            "trace_signature": vuln_features["stack_trace_signature"],
            "auth_signature": 1.0 if kwargs.get("status_code") in (401, 403) else 0.0,
            "validation_signature": 1.0 if kwargs.get("status_code") in (400, 422) else 0.0,
            "status_code": float(kwargs.get("status_code") or 0),
            "body_len_log": vuln_features["body_bytes_log"],
        }
        return {
            "vulnerability": self.predict_vulnerability(vuln_features),
            "error_signature": self.classify_error_signature(error_features),
        }

    def http_features(self, **kwargs: Any) -> dict[str, float]:
        return extract_http_features(**kwargs)


_engine: InferenceEngine | None = None


def get_inference_engine() -> InferenceEngine:
    global _engine
    if _engine is None:
        _engine = InferenceEngine()
    return _engine
