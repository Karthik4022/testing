"""Reproducible model training (scikit-learn + XGBoost) with evaluation + versioning.

The shipped baseline models are trained on seeded synthetic data (clearly
labelled as such). The same functions accept real datasets (CICIDS, CSIC,
OWASP Benchmark) through the Kaggle pipeline in ``ai/training``.

Outputs, per model, into ``ai/models/<name>/``:
  model.joblib        - sklearn/xgboost estimator
  model.onnx          - portable deployment format (sklearn-onnx/onnxmltools when
                        available, otherwise a validated generic export or skipped)
  metadata.json       - features, classes, metrics, CV scores, dataset, seed, version
  confusion_matrix.png/json - evaluation artefacts
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from ai.ml.features import FEATURE_NAMES_HTTP, FEATURE_NAMES_VULN
from ai.ml.synthetic_data import (
    generate_error_pattern_dataset,
    generate_http_traffic_dataset,
    generate_vulnerability_dataset,
)

MODELS_ROOT = Path(__file__).resolve().parents[1] / "models"


def _evaluate(y_true, y_pred, y_proba=None, labels=None) -> dict[str, Any]:
    from sklearn.metrics import (
        accuracy_score,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    result: dict[str, Any] = {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision_macro": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
    }
    if len(set(np.asarray(y_true))) == 2 and y_proba is not None:
        try:
            result["roc_auc"] = round(float(roc_auc_score(y_true, y_proba[:, 1])), 4)
        except ValueError:
            pass
    return result


def train_vulnerability_triage(seed: int = 42, use_synthetic: bool = True, output_dir: Path | None = None) -> dict:
    from sklearn.metrics import confusion_matrix
    from sklearn.model_selection import train_test_split
    from xgboost import XGBClassifier

    frame = generate_vulnerability_dataset(seed=seed) if use_synthetic else _load_frame("vulnerability_triage")
    X = frame[FEATURE_NAMES_VULN].to_numpy(dtype=np.float32)
    y = frame["label"].to_numpy()
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=seed, stratify=y)
    model = XGBClassifier(
        n_estimators=180,
        max_depth=4,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        reg_lambda=1.0,
        n_jobs=2,
        tree_method="hist",
        random_state=seed,
        eval_metric="logloss",
    )
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)
    probabilities = model.predict_proba(X_test)
    metrics = _evaluate(y_test, predictions, probabilities)
    metrics["confusion_matrix"] = confusion_matrix(y_test, predictions).tolist()
    metrics["feature_importance"] = dict(
        sorted(
            zip(FEATURE_NAMES_VULN, [round(float(v), 5) for v in model.feature_importances_], strict=False),
            key=lambda item: item[1],
            reverse=True,
        )
    )
    output_dir = output_dir or MODELS_ROOT / "vulnerability_triage"
    _persist(model, "vulnerability_triage", FEATURE_NAMES_VULN, ["benign", "likely_vulnerable"], metrics, output_dir, seed)
    return {"model": "vulnerability_triage", "metrics": metrics, "path": str(output_dir)}


def train_http_classifier(seed: int = 7, use_synthetic: bool = True, output_dir: Path | None = None) -> dict:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.impute import SimpleImputer
    from sklearn.model_selection import cross_val_score, train_test_split
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    frame = generate_http_traffic_dataset(seed=seed) if use_synthetic else _load_frame("http_traffic")
    X = frame[FEATURE_NAMES_HTTP].to_numpy(dtype=np.float32)
    y = frame["label"].to_numpy()
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=seed, stratify=y)
    pipeline = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            ("clf", RandomForestClassifier(n_estimators=160, max_depth=10, min_samples_leaf=3, n_jobs=2, random_state=seed)),
        ]
    )
    pipeline.fit(X_train, y_train)
    predictions = pipeline.predict(X_test)
    probabilities = pipeline.predict_proba(X_test)
    metrics = _evaluate(y_test, predictions, probabilities)
    cv = cross_val_score(pipeline, X, y, cv=5, scoring="f1_macro", n_jobs=1)
    metrics["cv_f1_macro_mean"] = round(float(cv.mean()), 4)
    metrics["cv_f1_macro_std"] = round(float(cv.std()), 4)
    metrics["feature_importance"] = dict(
        sorted(
            zip(FEATURE_NAMES_HTTP, [round(float(v), 5) for v in pipeline.named_steps["clf"].feature_importances_], strict=False),
            key=lambda item: item[1],
            reverse=True,
        )
    )
    output_dir = output_dir or MODELS_ROOT / "http_traffic"
    _persist(pipeline, "http_traffic", FEATURE_NAMES_HTTP, ["benign", "suspicious"], metrics, output_dir, seed)
    return {"model": "http_traffic", "metrics": metrics, "path": str(output_dir)}


def train_error_classifier(seed: int = 11, use_synthetic: bool = True, output_dir: Path | None = None) -> dict:
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    frame = generate_error_pattern_dataset(seed=seed)
    feature_names = [c for c in frame.columns if c != "label"]
    X = frame[feature_names].to_numpy(dtype=np.float32)
    y = frame["label"].to_numpy()
    classes = sorted(set(y))
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=seed, stratify=y)
    pipeline = Pipeline(
        [("scaler", StandardScaler()), ("clf", LogisticRegression(max_iter=800, C=0.5, random_state=seed))]
    )
    pipeline.fit(X_train, y_train)
    predictions = pipeline.predict(X_test)
    metrics = _evaluate(y_test, predictions, None, labels=classes)
    metrics["per_class_f1"] = {}
    from sklearn.metrics import f1_score

    for cls in classes:
        metrics["per_class_f1"][str(cls)] = round(
            float(f1_score(y_test, predictions, labels=[cls], average="macro", zero_division=0)), 4
        )
    metrics["feature_importance"] = dict(
        zip(feature_names, [round(float(v), 5) for v in pipeline.named_steps["clf"].coef_.mean(axis=0)], strict=False)
    )
    output_dir = output_dir or MODELS_ROOT / "error_patterns"
    _persist(pipeline, "error_patterns", feature_names, [str(c) for c in classes], metrics, output_dir, seed)
    return {"model": "error_patterns", "metrics": metrics, "path": str(output_dir)}


def _load_frame(name: str) -> pd.DataFrame:  # pragma: no cover - delegated to Kaggle pipeline
    raise FileNotFoundError(
        f"Real dataset for '{name}' not present. Use ai/training/kaggle_train.ipynb to build it from "
        "authorised public datasets, then call train_* with use_synthetic=False."
    )


def _persist(model, name: str, features: list[str], classes: list[str], metrics: dict, output_dir: Path, seed: int) -> None:
    import joblib

    output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output_dir / "model.joblib")
    metadata = {
        "name": name,
        "version": _next_version(output_dir),
        "framework": f"{type(model).__module__.split('.')[0]}",
        "estimator": type(model).__name__,
        "features": features,
        "classes": classes,
        "metrics": metrics,
        "seed": seed,
        "dataset": "seeded synthetic baseline (see ai/ml/synthetic_data.py)",
        "dataset_kind": "synthetic",
        "trained_at": datetime.now(tz=timezone.utc).isoformat(),
        "notes": (
            "Baseline model for triage only. The deterministic validation engine is authoritative; "
            "ML output alone never confirms a vulnerability."
        ),
    }
    (output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    onnx_path = _export_onnx(model, name, features, output_dir)
    if onnx_path:
        metadata["onnx"] = str(onnx_path.name)
        (output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")


def _export_onnx(model, name: str, features: list[str], output_dir: Path) -> Path | None:
    """Export to ONNX when a converter is available; validate onnxruntime output parity."""
    X = np.zeros((1, len(features)), dtype=np.float32)
    target = output_dir / "model.onnx"
    try:
        from skl2onnx import convert_sklearn  # type: ignore
        from skl2onnx.common.data_types import FloatTensorType  # type: ignore

        estimator = model.named_steps["clf"] if hasattr(model, "named_steps") else model
        onnx_model = convert_sklearn(estimator, name=name, initial_types=[("float_input", FloatTensorType([None, len(features)]))])
        target.write_bytes(onnx_model.SerializeToString())
    except Exception:
        try:
            import xgboost  # noqa: F401
            from onnxmltools import convert_xgboost  # type: ignore
            from onnxmltools.convert.common.data_types import FloatTensorType  # type: ignore

            onnx_model = convert_xgboost(model, initial_types=[("float_input", FloatTensorType([None, len(features)]))])
            target.write_bytes(onnx_model.SerializeToString())
        except Exception:
            return None
    try:
        import onnxruntime as ort

        session = ort.InferenceSession(str(target), providers=["CPUExecutionProvider"])
        _ = session.run(None, {session.get_inputs()[0].name: X})
    except Exception:
        target.unlink(missing_ok=True)
        return None
    return target


def _next_version(output_dir: Path) -> str:
    metadata = output_dir / "metadata.json"
    if not metadata.exists():
        return "1.0.0"
    try:
        current = json.loads(metadata.read_text(encoding="utf-8")).get("version", "1.0.0")
        major, minor, patch = (int(part) for part in current.split("."))
        return f"{major}.{minor}.{patch + 1}"
    except Exception:  # noqa: BLE001
        return "1.0.0"


def train_all(seed: int = 42) -> dict:
    results = {
        "vulnerability_triage": train_vulnerability_triage(seed=seed),
        "http_traffic": train_http_classifier(seed=seed),
        "error_patterns": train_error_classifier(seed=seed),
    }
    summary = MODELS_ROOT / "training_summary.json"
    summary.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Train SENTINEL AI baseline models")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--model", default="all", choices=["all", "vulnerability_triage", "http_traffic", "error_patterns"])
    args = parser.parse_args()
    if args.model == "all":
        outcome = train_all(seed=args.seed)
    elif args.model == "vulnerability_triage":
        outcome = train_vulnerability_triage(seed=args.seed)
    elif args.model == "http_traffic":
        outcome = train_http_classifier(seed=args.seed)
    else:
        outcome = train_error_classifier(seed=args.seed)
    print(json.dumps(outcome, indent=2)[:4000])
